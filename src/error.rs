use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    // ── Parse errors ──────────────────────────────────────────────────────────
    #[error("Failed to parse log line: {0}")]
    ParseError(String),

    #[error("Unsupported log format: {0}")]
    UnsupportedFormat(String),

    // ── I/O ───────────────────────────────────────────────────────────────────
    #[error("File not found: {0}")]
    FileNotFound(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    // ── Database ──────────────────────────────────────────────────────────────
    #[error("Database error: {0}")]
    Database(#[from] sqlx::Error),

    // ── Kafka ─────────────────────────────────────────────────────────────────
    #[cfg(feature = "kafka")]
    #[error("Kafka error: {0}")]
    Kafka(String),

    // ── Configuration ─────────────────────────────────────────────────────────
    #[error("Missing config: {0}")]
    MissingConfig(String),

    // ── General ───────────────────────────────────────────────────────────────
    #[error("Internal error: {0}")]
    Internal(String),

    #[error(transparent)]
    Anyhow(#[from] anyhow::Error),
}

// Allow actix-web to return AppError as an HTTP response
impl actix_web::ResponseError for AppError {
    fn error_response(&self) -> actix_web::HttpResponse {
        use actix_web::HttpResponse;
        let body = serde_json::json!({
            "error": self.to_string(),
            "status": self.status_code().as_u16(),
        });
        HttpResponse::build(self.status_code()).json(body)
    }

    fn status_code(&self) -> actix_web::http::StatusCode {
        use actix_web::http::StatusCode;
        match self {
            AppError::FileNotFound(_) => StatusCode::NOT_FOUND,
            AppError::ParseError(_) | AppError::UnsupportedFormat(_) => StatusCode::BAD_REQUEST,
            AppError::MissingConfig(_) => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}
