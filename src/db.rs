use crate::error::AppError;
use crate::models::{Alert, AlertSeverity, IpCount, LogEntry, LogLevel, LogQueryParams, LogSource, PathCount, StatusCount};
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

// ─────────────────────────────────────────────────────────────────────────────
//  Pool initialisation
// ─────────────────────────────────────────────────────────────────────────────

pub async fn create_pool(database_url: &str) -> Result<PgPool, AppError> {
    let pool = PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(database_url)
        .await?;

    tracing::info!("Connected to PostgreSQL");
    Ok(pool)
}

/// Run database migrations from the `migrations/` folder.
pub async fn run_migrations(pool: &PgPool) -> Result<(), AppError> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| AppError::Database(e.into()))?;
    tracing::info!("Database migrations applied");
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  Log Entry CRUD
// ─────────────────────────────────────────────────────────────────────────────

pub async fn insert_log(pool: &PgPool, entry: &LogEntry) -> Result<(), AppError> {
    sqlx::query(
        r#"
        INSERT INTO log_entries
            (id, timestamp, source, level, ip, method, path,
             status_code, bytes, response_time_ms, message, raw)
        VALUES
            ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        ON CONFLICT (id) DO NOTHING
        "#,
    )
    .bind(entry.id)
    .bind(entry.timestamp)
    .bind(entry.source.to_string())
    .bind(entry.level.to_string())
    .bind(&entry.ip)
    .bind(&entry.method)
    .bind(&entry.path)
    .bind(entry.status_code)
    .bind(entry.bytes)
    .bind(entry.response_time_ms)
    .bind(&entry.message)
    .bind(&entry.raw)
    .execute(pool)
    .await?;

    Ok(())
}

pub async fn insert_logs_bulk(pool: &PgPool, entries: &[LogEntry]) -> Result<(), AppError> {
    // Use a transaction for batch inserts — much faster
    let mut tx = pool.begin().await?;
    for entry in entries {
        sqlx::query(
            r#"
            INSERT INTO log_entries
                (id, timestamp, source, level, ip, method, path,
                 status_code, bytes, response_time_ms, message, raw)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
            ON CONFLICT (id) DO NOTHING
            "#,
        )
        .bind(entry.id)
        .bind(entry.timestamp)
        .bind(entry.source.to_string())
        .bind(entry.level.to_string())
        .bind(&entry.ip)
        .bind(&entry.method)
        .bind(&entry.path)
        .bind(entry.status_code)
        .bind(entry.bytes)
        .bind(entry.response_time_ms)
        .bind(&entry.message)
        .bind(&entry.raw)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn get_log_by_id(pool: &PgPool, id: Uuid) -> Result<Option<LogEntry>, AppError> {
    let row = sqlx::query_as::<_, LogEntryRow>(
        "SELECT * FROM log_entries WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(Into::into))
}

pub async fn list_logs(
    pool:   &PgPool,
    params: &LogQueryParams,
) -> Result<Vec<LogEntry>, AppError> {
    let limit  = params.limit.unwrap_or(100).min(1000);
    let offset = params.offset.unwrap_or(0);

    // Build dynamic query (sqlx doesn't support dynamic columns easily, so we
    // use a String-based query with bind parameters for safety).
    let mut sql = String::from(
        "SELECT * FROM log_entries WHERE 1=1",
    );
    let mut bind_idx = 1usize;

    if params.level.is_some()      { sql.push_str(&format!(" AND level = ${bind_idx}"));        bind_idx += 1; }
    if params.source.is_some()     { sql.push_str(&format!(" AND source = ${bind_idx}"));       bind_idx += 1; }
    if params.ip.is_some()         { sql.push_str(&format!(" AND ip = ${bind_idx}"));           bind_idx += 1; }
    if params.status_min.is_some() { sql.push_str(&format!(" AND status_code >= ${bind_idx}")); bind_idx += 1; }
    if params.status_max.is_some() { sql.push_str(&format!(" AND status_code <= ${bind_idx}")); bind_idx += 1; }

    sql.push_str(&format!(" ORDER BY timestamp DESC LIMIT ${bind_idx} OFFSET ${}", bind_idx + 1));

    let mut q = sqlx::query_as::<_, LogEntryRow>(&sql);
    if let Some(v) = &params.level      { q = q.bind(v); }
    if let Some(v) = &params.source     { q = q.bind(v); }
    if let Some(v) = &params.ip         { q = q.bind(v); }
    if let Some(v) = params.status_min  { q = q.bind(v); }
    if let Some(v) = params.status_max  { q = q.bind(v); }
    q = q.bind(limit).bind(offset);

    let rows = q.fetch_all(pool).await?;
    Ok(rows.into_iter().map(Into::into).collect())
}

pub async fn count_logs(pool: &PgPool) -> Result<i64, AppError> {
    let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM log_entries")
        .fetch_one(pool)
        .await?;
    Ok(row.0)
}

// ─────────────────────────────────────────────────────────────────────────────
//  Alert CRUD
// ─────────────────────────────────────────────────────────────────────────────

pub async fn insert_alert(pool: &PgPool, alert: &Alert) -> Result<(), AppError> {
    let affected_ips = serde_json::to_value(&alert.affected_ips)
        .unwrap_or(serde_json::Value::Array(vec![]));

    sqlx::query(
        r#"
        INSERT INTO alerts
            (id, timestamp, severity, alert_type, description,
             affected_ips, log_count, metadata)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
        ON CONFLICT (id) DO NOTHING
        "#,
    )
    .bind(alert.id)
    .bind(alert.timestamp)
    .bind(alert.severity.to_string())
    .bind(&alert.alert_type)
    .bind(&alert.description)
    .bind(affected_ips)
    .bind(&alert.affected_ips)
    .bind(alert.log_count as i64)
    .bind(&alert.metadata)
    .execute(pool)
    .await?;

    Ok(())
}

pub async fn list_alerts(pool: &PgPool, limit: i64) -> Result<Vec<Alert>, AppError> {
    let rows = sqlx::query_as::<_, AlertRow>(
        "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;

    Ok(rows.into_iter().map(Into::into).collect())
}

pub async fn count_alerts(pool: &PgPool) -> Result<i64, AppError> {
    let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM alerts")
        .fetch_one(pool)
        .await?;
    Ok(row.0)
}

// ─────────────────────────────────────────────────────────────────────────────
//  Stats queries
// ─────────────────────────────────────────────────────────────────────────────

pub async fn error_rate(pool: &PgPool) -> Result<f64, AppError> {
    let total: i64 = {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM log_entries")
            .fetch_one(pool)
            .await?;
        row.0
    };
    if total == 0 {
        return Ok(0.0);
    }
    let errors: i64 = {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM log_entries WHERE status_code >= 500",
        )
        .fetch_one(pool)
        .await?;
        row.0
    };
    Ok(errors as f64 / total as f64)
}

pub async fn top_ips(pool: &PgPool, n: i64) -> Result<Vec<IpCount>, AppError> {
    let rows = sqlx::query_as::<_, IpCount>(
        "SELECT ip, COUNT(*) AS count FROM log_entries WHERE ip IS NOT NULL
         GROUP BY ip ORDER BY count DESC LIMIT $1",
    )
    .bind(n)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn top_paths(pool: &PgPool, n: i64) -> Result<Vec<PathCount>, AppError> {
    let rows = sqlx::query_as::<_, PathCount>(
        "SELECT path, COUNT(*) AS count FROM log_entries WHERE path IS NOT NULL
         GROUP BY path ORDER BY count DESC LIMIT $1",
    )
    .bind(n)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn status_distribution(pool: &PgPool) -> Result<Vec<StatusCount>, AppError> {
    let rows = sqlx::query_as::<_, StatusCount>(
        "SELECT status_code, COUNT(*) AS count FROM log_entries
         WHERE status_code IS NOT NULL
         GROUP BY status_code ORDER BY status_code",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

// ─────────────────────────────────────────────────────────────────────────────
//  Internal row types  (needed because sqlx can't deserialise custom enums
//  without runtime type mappings, so we map via String intermediary)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct LogEntryRow {
    id:               Uuid,
    timestamp:        chrono::DateTime<chrono::Utc>,
    source:           String,
    level:            String,
    ip:               Option<String>,
    method:           Option<String>,
    path:             Option<String>,
    status_code:      Option<i32>,
    bytes:            Option<i64>,
    response_time_ms: Option<f64>,
    message:          String,
    raw:              String,
}

impl From<LogEntryRow> for LogEntry {
    fn from(r: LogEntryRow) -> Self {
        let source = match r.source.to_lowercase().as_str() {
            "nginx"   => LogSource::Nginx,
            "syslog"  => LogSource::Syslog,
            "json"    => LogSource::Json,
            _         => LogSource::Unknown,
        };
        let level = match r.level.to_uppercase().as_str() {
            "CRITICAL" => LogLevel::Critical,
            "ERROR"    => LogLevel::Error,
            "WARNING"  => LogLevel::Warning,
            "DEBUG"    => LogLevel::Debug,
            _          => LogLevel::Info,
        };
        LogEntry {
            id:               r.id,
            timestamp:        r.timestamp,
            source,
            level,
            ip:               r.ip,
            method:           r.method,
            path:             r.path,
            status_code:      r.status_code,
            bytes:            r.bytes,
            response_time_ms: r.response_time_ms,
            message:          r.message,
            raw:              r.raw,
        }
    }
}

#[derive(sqlx::FromRow)]
struct AlertRow {
    id:           Uuid,
    timestamp:    chrono::DateTime<chrono::Utc>,
    severity:     String,
    alert_type:   String,
    description:  String,
    affected_ips: serde_json::Value,
    log_count:    i64,
    metadata:     serde_json::Value,
}

impl From<AlertRow> for Alert {
    fn from(r: AlertRow) -> Self {
        let severity = match r.severity.to_uppercase().as_str() {
            "CRITICAL" => AlertSeverity::Critical,
            "HIGH"     => AlertSeverity::High,
            "MEDIUM"   => AlertSeverity::Medium,
            _          => AlertSeverity::Low,
        };
        let affected_ips = r
            .affected_ips
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();

        Alert {
            id:           r.id,
            timestamp:    r.timestamp,
            severity,
            alert_type:   r.alert_type,
            description:  r.description,
            affected_ips,
            log_count:    r.log_count as usize,
            metadata:     r.metadata,
        }
    }
}
