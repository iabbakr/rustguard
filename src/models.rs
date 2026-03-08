use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ─────────────────────────────────────────────────────────────────────────────
//  Log Level
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, sqlx::Type)]
#[sqlx(type_name = "text")]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
    Critical,
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogLevel::Debug    => write!(f, "DEBUG"),
            LogLevel::Info     => write!(f, "INFO"),
            LogLevel::Warning  => write!(f, "WARNING"),
            LogLevel::Error    => write!(f, "ERROR"),
            LogLevel::Critical => write!(f, "CRITICAL"),
        }
    }
}

impl LogLevel {
    /// Derive level from HTTP status code
    pub fn from_status(code: i32) -> Self {
        match code {
            200..=399 => LogLevel::Info,
            400..=499 => LogLevel::Warning,
            500..=599 => LogLevel::Error,
            _         => LogLevel::Debug,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Log Source / Format
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, sqlx::Type)]
#[sqlx(type_name = "text")]
#[serde(rename_all = "lowercase")]
pub enum LogSource {
    Nginx,
    Syslog,
    Json,
    Unknown,
}

impl std::fmt::Display for LogSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogSource::Nginx   => write!(f, "nginx"),
            LogSource::Syslog  => write!(f, "syslog"),
            LogSource::Json    => write!(f, "json"),
            LogSource::Unknown => write!(f, "unknown"),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Log Entry  (core data model)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct LogEntry {
    pub id:               Uuid,
    pub timestamp:        DateTime<Utc>,
    pub source:           LogSource,
    pub level:            LogLevel,
    pub ip:               Option<String>,
    pub method:           Option<String>,
    pub path:             Option<String>,
    pub status_code:      Option<i32>,
    pub bytes:            Option<i64>,
    pub response_time_ms: Option<f64>,
    pub message:          String,
    pub raw:              String,
}

impl LogEntry {
    pub fn new(raw: String, message: String, source: LogSource, level: LogLevel) -> Self {
        Self {
            id:               Uuid::new_v4(),
            timestamp:        Utc::now(),
            source,
            level,
            ip:               None,
            method:           None,
            path:             None,
            status_code:      None,
            bytes:            None,
            response_time_ms: None,
            message,
            raw,
        }
    }

    /// Convenience: is this a server-side error?
    pub fn is_server_error(&self) -> bool {
        self.status_code
            .map(|s| (500..=599).contains(&s))
            .unwrap_or(false)
    }

    /// Convenience: is this a client error?
    pub fn is_client_error(&self) -> bool {
        self.status_code
            .map(|s| (400..=499).contains(&s))
            .unwrap_or(false)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Alert Severity
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, sqlx::Type)]
#[sqlx(type_name = "text")]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AlertSeverity::Low      => write!(f, "LOW"),
            AlertSeverity::Medium   => write!(f, "MEDIUM"),
            AlertSeverity::High     => write!(f, "HIGH"),
            AlertSeverity::Critical => write!(f, "CRITICAL"),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Alert  (output of the anomaly detector)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id:           Uuid,
    pub timestamp:    DateTime<Utc>,
    pub severity:     AlertSeverity,
    pub alert_type:   String,
    pub description:  String,
    pub affected_ips: Vec<String>,
    pub log_count:    usize,
    pub metadata:     serde_json::Value,
}

impl Alert {
    pub fn new(
        severity:     AlertSeverity,
        alert_type:   impl Into<String>,
        description:  impl Into<String>,
        affected_ips: Vec<String>,
        log_count:    usize,
    ) -> Self {
        Self {
            id:           Uuid::new_v4(),
            timestamp:    Utc::now(),
            severity,
            alert_type:   alert_type.into(),
            description:  description.into(),
            affected_ips,
            log_count,
            metadata:     serde_json::Value::Object(Default::default()),
        }
    }

    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = metadata;
        self
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  API request / response DTOs
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct IngestLogRequest {
    pub line:   String,
    pub format: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BatchIngestRequest {
    pub lines:  Vec<String>,
    pub format: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LogQueryParams {
    pub level:      Option<String>,
    pub source:     Option<String>,
    pub ip:         Option<String>,
    pub status_min: Option<i32>,
    pub status_max: Option<i32>,
    pub limit:      Option<i64>,
    pub offset:     Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct StatsResponse {
    pub total_logs:     i64,
    pub total_alerts:   i64,
    pub error_rate:     f64,
    pub top_ips:        Vec<IpCount>,
    pub top_paths:      Vec<PathCount>,
    pub status_dist:    Vec<StatusCount>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct IpCount {
    pub ip:    Option<String>,
    pub count: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct PathCount {
    pub path:  Option<String>,
    pub count: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct StatusCount {
    pub status_code: Option<i32>,
    pub count:       i64,
}
