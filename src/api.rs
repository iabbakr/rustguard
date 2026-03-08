use actix_cors::Cors;
use actix_web::{
    middleware::Logger,
    web::{self, Data, Json, Path, Query},
    App, HttpResponse, HttpServer, Responder,
};
use std::sync::Arc;

use crate::{
    analyzer::AnomalyDetector,
    config::Config,
    db,
    error::AppError,
    kafka::producer::KafkaProducer,
    models::{
        Alert, BatchIngestRequest, IngestLogRequest, LogQueryParams, StatsResponse,
    },
    parser::build_parser,
};
use sqlx::PgPool;
use uuid::Uuid;

// ─────────────────────────────────────────────────────────────────────────────
//  Shared application state
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct AppState {
    pub pool:     PgPool,
    pub kafka:    Option<Arc<KafkaProducer>>,
    pub config:   Config,
    pub detector: Arc<AnomalyDetector>,
}

// ─────────────────────────────────────────────────────────────────────────────
//  Server startup
// ─────────────────────────────────────────────────────────────────────────────

pub async fn run(port: u16, workers: usize, config: Config) -> anyhow::Result<()> {
    // ── Database ──────────────────────────────────────────────────────────────
    let pool = db::create_pool(&config.database_url).await?;
    db::run_migrations(&pool).await?;

    // ── Kafka (optional) ──────────────────────────────────────────────────────
    let kafka = KafkaProducer::new(&config.kafka_brokers, &config.kafka_alert_topic)
        .ok()
        .map(Arc::new);

    let detector = Arc::new(AnomalyDetector::new(config.clone()));

    let state = Data::new(AppState {
        pool,
        kafka,
        config: config.clone(),
        detector,
    });

    let bind_addr = format!("{}:{}", config.server_host, port);
    tracing::info!("RustGuard API listening on http://{}", bind_addr);

    HttpServer::new(move || {
        let cors = Cors::default()
            .allow_any_origin()
            .allow_any_method()
            .allow_any_header();

        App::new()
            .app_data(state.clone())
            .wrap(cors)
            .wrap(Logger::default())
            .service(
                web::scope("/api/v1")
                    // Health
                    .route("/health",            web::get().to(health))
                    // Stats
                    .route("/stats",             web::get().to(get_stats))
                    // Log entries
                    .route("/logs",              web::get().to(list_logs))
                    .route("/logs",              web::post().to(ingest_log))
                    .route("/logs/batch",        web::post().to(ingest_batch))
                    .route("/logs/{id}",         web::get().to(get_log))
                    // Alerts
                    .route("/alerts",            web::get().to(list_alerts))
                    .route("/alerts/{id}",       web::get().to(get_alert))
                    // Manual analysis trigger
                    .route("/analyze",           web::post().to(trigger_analysis)),
            )
    })
    .workers(workers)
    .bind(&bind_addr)?
    .run()
    .await?;

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// GET /api/v1/health
async fn health(state: Data<AppState>) -> impl Responder {
    // Ping DB
    let db_ok = sqlx::query("SELECT 1")
        .execute(&state.pool)
        .await
        .is_ok();

    let status = if db_ok { "healthy" } else { "degraded" };
    let code   = if db_ok { 200 } else { 503 };

    HttpResponse::build(actix_web::http::StatusCode::from_u16(code).unwrap())
        .json(serde_json::json!({
            "status":  status,
            "version": env!("CARGO_PKG_VERSION"),
            "db":      if db_ok { "up" } else { "down" },
            "kafka":   if state.kafka.is_some() { "enabled" } else { "disabled" },
        }))
}

/// GET /api/v1/stats
async fn get_stats(state: Data<AppState>) -> Result<impl Responder, AppError> {
    let (total_logs, total_alerts, error_rate, top_ips, top_paths, status_dist) = tokio::try_join!(
        db::count_logs(&state.pool),
        db::count_alerts(&state.pool),
        db::error_rate(&state.pool),
        db::top_ips(&state.pool, 10),
        db::top_paths(&state.pool, 10),
        db::status_distribution(&state.pool),
    )?;

    Ok(Json(StatsResponse {
        total_logs,
        total_alerts,
        error_rate,
        top_ips,
        top_paths,
        status_dist,
    }))
}

/// POST /api/v1/logs
async fn ingest_log(
    state:   Data<AppState>,
    payload: Json<IngestLogRequest>,
) -> Result<impl Responder, AppError> {
    let fmt    = payload.format.as_deref().unwrap_or("auto");
    let parser = build_parser(fmt, &payload.line);
    let entry  = parser.parse_line(&payload.line)?;

    db::insert_log(&state.pool, &entry).await?;

    // Run analysis on single entry (fast-path rules only)
    let alerts = state.detector.analyze(std::slice::from_ref(&entry));
    if !alerts.is_empty() {
        persist_and_publish_alerts(&state, &alerts).await?;
    }

    Ok(Json(serde_json::json!({
        "id":      entry.id,
        "level":   entry.level.to_string(),
        "source":  entry.source.to_string(),
        "alerts":  alerts.len(),
    })))
}

/// POST /api/v1/logs/batch
async fn ingest_batch(
    state:   Data<AppState>,
    payload: Json<BatchIngestRequest>,
) -> Result<impl Responder, AppError> {
    if payload.lines.is_empty() {
        return Ok(Json(serde_json::json!({ "inserted": 0, "alerts": 0 })));
    }

    let fmt    = payload.format.as_deref().unwrap_or("auto");
    let parser = build_parser(fmt, &payload.lines[0]);

    let entries: Vec<_> = payload
        .lines
        .iter()
        .filter_map(|line| parser.parse_line(line).ok())
        .collect();

    let inserted = entries.len();
    db::insert_logs_bulk(&state.pool, &entries).await?;

    let alerts = state.detector.analyze(&entries);
    let alert_count = alerts.len();
    if !alerts.is_empty() {
        persist_and_publish_alerts(&state, &alerts).await?;
    }

    Ok(Json(serde_json::json!({
        "inserted": inserted,
        "alerts":   alert_count,
    })))
}

/// GET /api/v1/logs
async fn list_logs(
    state:  Data<AppState>,
    params: Query<LogQueryParams>,
) -> Result<impl Responder, AppError> {
    let entries = db::list_logs(&state.pool, &params).await?;
    Ok(Json(entries))
}

/// GET /api/v1/logs/{id}
async fn get_log(
    state:   Data<AppState>,
    id_path: Path<String>,
) -> Result<impl Responder, AppError> {
    let id = Uuid::parse_str(&id_path)
        .map_err(|_| AppError::ParseError("Invalid UUID".into()))?;

    let entry = db::get_log_by_id(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::FileNotFound(id.to_string()))?;

    Ok(Json(entry))
}

/// GET /api/v1/alerts
async fn list_alerts(state: Data<AppState>) -> Result<impl Responder, AppError> {
    let alerts = db::list_alerts(&state.pool, 100).await?;
    Ok(Json(alerts))
}

/// GET /api/v1/alerts/{id}
async fn get_alert(
    state:   Data<AppState>,
    id_path: Path<String>,
) -> Result<impl Responder, AppError> {
    let id = Uuid::parse_str(&id_path)
        .map_err(|_| AppError::ParseError("Invalid UUID".into()))?;

    let alerts = db::list_alerts(&state.pool, 1000).await?;
    let alert  = alerts
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| AppError::FileNotFound(id.to_string()))?;

    Ok(Json(alert))
}

/// POST /api/v1/analyze  — re-run analysis over recently ingested logs
async fn trigger_analysis(state: Data<AppState>) -> Result<impl Responder, AppError> {
    let params = crate::models::LogQueryParams {
        limit:      Some(state.config.window_size as i64 * 2),
        offset:     None,
        level:      None,
        source:     None,
        ip:         None,
        status_min: None,
        status_max: None,
    };
    let entries = db::list_logs(&state.pool, &params).await?;
    let alerts  = state.detector.analyze(&entries);
    let count   = alerts.len();

    if !alerts.is_empty() {
        persist_and_publish_alerts(&state, &alerts).await?;
    }

    Ok(Json(serde_json::json!({ "alerts_generated": count })))
}

// ─────────────────────────────────────────────────────────────────────────────
//  Helpers
// ─────────────────────────────────────────────────────────────────────────────

async fn persist_and_publish_alerts(
    state:  &AppState,
    alerts: &[Alert],
) -> Result<(), AppError> {
    for alert in alerts {
        tracing::warn!(
            "[ALERT] {} | {} | {}",
            alert.severity,
            alert.alert_type,
            alert.description
        );

        db::insert_alert(&state.pool, alert).await?;

        if let Some(kafka) = &state.kafka {
            if let Err(e) = kafka.send_alert(alert).await {
                tracing::error!("Kafka publish failed: {}", e);
                // Don't propagate — Kafka failure shouldn't abort the request
            }
        }
    }
    Ok(())
}
