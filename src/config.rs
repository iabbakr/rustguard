use crate::error::AppError;
use std::env;

/// Central config loaded from environment variables / .env file.
#[derive(Debug, Clone)]
pub struct Config {
    // Database
    pub database_url: String,

    // Kafka
    pub kafka_brokers: String,
    pub kafka_alert_topic: String,

    // Server
    pub server_host: String,
    pub server_port: u16,
    pub server_workers: usize,

    // Analyzer
    pub error_rate_threshold: f64,   // e.g. 0.20 = 20 %
    pub brute_force_threshold: usize, // e.g. 40 failed reqs per window
    pub rapid_request_threshold: usize, // e.g. 200 reqs per window
    pub window_size: usize,           // sliding window (# of log entries)
    pub large_response_bytes: i64,    // bytes > this → alert
    pub high_latency_ms: f64,         // ms  > this → alert

    // Logging
    pub log_level: String,
}

impl Config {
    /// Attempts to load configuration from environment variables.
    /// Returns AppError::MissingConfig if critical variables are not set.
    pub fn from_env() -> Result<Self, AppError> {
        // 1. Required Variables (will return Err if missing)
        // This hooks up your AppError::MissingConfig variant!
        let database_url = get_required_env("DATABASE_URL")?;
        let kafka_brokers = get_required_env("KAFKA_BROKERS")?;

        // 2. Optional Variables (with defaults)
        Ok(Self {
            database_url,
            kafka_brokers,
            kafka_alert_topic: env_or("KAFKA_ALERT_TOPIC", "rustguard.alerts"),
            server_host: env_or("SERVER_HOST", "0.0.0.0"),
            server_port: parse_env_or("SERVER_PORT", 8080),
            server_workers: parse_env_or("SERVER_WORKERS", 4),
            error_rate_threshold: parse_env_or("ERROR_RATE_THRESHOLD", 0.20),
            brute_force_threshold: parse_env_or("BRUTE_FORCE_THRESHOLD", 40),
            rapid_request_threshold: parse_env_or("RAPID_REQUEST_THRESHOLD", 200),
            window_size: parse_env_or("WINDOW_SIZE", 100),
            large_response_bytes: parse_env_or("LARGE_RESPONSE_BYTES", 10_485_760),
            high_latency_ms: parse_env_or("HIGH_LATENCY_MS", 5000.0),
            log_level: env_or("RUST_LOG", "rustguard=info"),
        })
    }
}

/// Helper to fetch a required environment variable or return an AppError.
fn get_required_env(key: &str) -> Result<String, AppError> {
    env::var(key).map_err(|_| AppError::MissingConfig(format!("Environment variable '{}' is required", key)))
}

/// Helper for string defaults.
fn env_or(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Helper for generic parsable types (u16, f64, etc) with defaults.
fn parse_env_or<T>(key: &str, default: T) -> T 
where 
    T: std::str::FromStr 
{
    env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}