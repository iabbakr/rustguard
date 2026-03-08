use crate::error::AppError;
use crate::models::{LogEntry, LogLevel, LogSource};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use std::sync::OnceLock;
use uuid::Uuid;

// ─────────────────────────────────────────────────────────────────────────────
//  Regex patterns (compiled once at startup)
// ─────────────────────────────────────────────────────────────────────────────

fn nginx_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Nginx "combined" log format
        // 127.0.0.1 - user [10/Oct/2000:13:55:36 -0700] "GET /path HTTP/1.1" 200 2326 "ref" "ua"
        Regex::new(
            r#"^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+[^"]*"\s+(\d{3})\s+(\d+)(?:\s+"([^"]*)"\s+"([^"]*)")?"#,
        )
        .unwrap()
    })
}

fn syslog_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // RFC 3164 syslog:  Jan  1 12:00:00 hostname process[pid]: message
        Regex::new(
            r"^(\w+\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\[]+)(?:\[(\d+)\])?:\s+(.*)",
        )
        .unwrap()
    })
}

fn syslog_level_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(CRITICAL|ERROR|WARNING|WARN|INFO|DEBUG)\b").unwrap())
}

fn nginx_time_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"response_time[=:\s]+(\d+\.?\d*)").unwrap())
}

// ─────────────────────────────────────────────────────────────────────────────
//  Parser trait
// ─────────────────────────────────────────────────────────────────────────────

pub trait Parser: Send + Sync {
    fn parse_line(&self, line: &str) -> Result<LogEntry, AppError>;
    fn source(&self) -> LogSource;
}

// ─────────────────────────────────────────────────────────────────────────────
//  Auto-detect format from first non-empty line
// ─────────────────────────────────────────────────────────────────────────────

pub fn detect_format(line: &str) -> LogSource {
    let trimmed = line.trim();
    if trimmed.starts_with('{') {
        return LogSource::Json;
    }
    if nginx_re().is_match(trimmed) {
        return LogSource::Nginx;
    }
    if syslog_re().is_match(trimmed) {
        return LogSource::Syslog;
    }
    LogSource::Unknown
}

/// Build a boxed parser from a format string or by auto-detection.
pub fn build_parser(format: &str, sample_line: &str) -> Box<dyn Parser> {
    match format.to_lowercase().as_str() {
        "nginx"   => Box::new(NginxParser),
        "syslog"  => Box::new(SyslogParser),
        "json"    => Box::new(JsonParser),
        _ => match detect_format(sample_line) {
            LogSource::Nginx   => Box::new(NginxParser),
            LogSource::Syslog  => Box::new(SyslogParser),
            LogSource::Json    => Box::new(JsonParser),
            LogSource::Unknown => Box::new(GenericParser),
        },
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Nginx Parser
// ─────────────────────────────────────────────────────────────────────────────

pub struct NginxParser;

impl Parser for NginxParser {
    fn source(&self) -> LogSource {
        LogSource::Nginx
    }

    fn parse_line(&self, line: &str) -> Result<LogEntry, AppError> {
        let re = nginx_re();
        let caps = re
            .captures(line)
            .ok_or_else(|| AppError::ParseError(format!("Not a valid nginx log: {}", &line[..line.len().min(80)])))?;

        let ip          = caps.get(1).map(|m| m.as_str().to_string());
        let time_str    = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let method      = caps.get(3).map(|m| m.as_str().to_string());
        let path        = caps.get(4).map(|m| m.as_str().to_string());
        let status_code = caps.get(5).and_then(|m| m.as_str().parse::<i32>().ok());
        let bytes       = caps.get(6).and_then(|m| m.as_str().parse::<i64>().ok());

        let timestamp = parse_nginx_time(time_str).unwrap_or_else(Utc::now);
        let level     = status_code.map(LogLevel::from_status).unwrap_or(LogLevel::Info);

        let message = format!(
            "{} {} {} → {}",
            method.as_deref().unwrap_or("-"),
            path.as_deref().unwrap_or("-"),
            status_code.unwrap_or(0),
            bytes.unwrap_or(0)
        );

        // Try to extract response_time if present in extra fields
        let response_time_ms = nginx_time_re()
            .captures(line)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse::<f64>().ok())
            .map(|s| s * 1000.0); // assume seconds → ms

        Ok(LogEntry {
            id: Uuid::new_v4(),
            timestamp,
            source: LogSource::Nginx,
            level,
            ip,
            method,
            path,
            status_code,
            bytes,
            response_time_ms,
            message,
            raw: line.to_string(),
        })
    }
}

/// Parse Nginx time format: `10/Oct/2000:13:55:36 -0700`
fn parse_nginx_time(s: &str) -> Option<DateTime<Utc>> {
    NaiveDateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z")
        .ok()
        .map(|dt| Utc.from_utc_datetime(&dt))
        .or_else(|| {
            // Try without timezone
            NaiveDateTime::parse_from_str(
                s.split_whitespace().next().unwrap_or(s),
                "%d/%b/%Y:%H:%M:%S",
            )
            .ok()
            .map(|dt| Utc.from_utc_datetime(&dt))
        })
}

// ─────────────────────────────────────────────────────────────────────────────
//  Syslog Parser  (RFC 3164)
// ─────────────────────────────────────────────────────────────────────────────

pub struct SyslogParser;

impl Parser for SyslogParser {
    fn source(&self) -> LogSource {
        LogSource::Syslog
    }

    fn parse_line(&self, line: &str) -> Result<LogEntry, AppError> {
        let re = syslog_re();
        let caps = re
            .captures(line)
            .ok_or_else(|| AppError::ParseError(format!("Not a valid syslog: {}", &line[..line.len().min(80)])))?;

        let time_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let host     = caps.get(2).map(|m| m.as_str().to_string());
        let message  = caps.get(5).map(|m| m.as_str().to_string()).unwrap_or_default();

        let timestamp = parse_syslog_time(time_str).unwrap_or_else(Utc::now);
        let level     = detect_syslog_level(&message);

        Ok(LogEntry {
            id:               Uuid::new_v4(),
            timestamp,
            source:           LogSource::Syslog,
            level,
            ip:               host, // store hostname in ip field
            method:           None,
            path:             None,
            status_code:      None,
            bytes:            None,
            response_time_ms: None,
            message:          message.clone(),
            raw:              line.to_string(),
        })
    }
}

fn parse_syslog_time(s: &str) -> Option<DateTime<Utc>> {
    let year = Utc::now().format("%Y").to_string();
    let with_year = format!("{} {}", year, s);
    NaiveDateTime::parse_from_str(&with_year, "%Y %b %e %H:%M:%S")
        .ok()
        .map(|dt| Utc.from_utc_datetime(&dt))
}

fn detect_syslog_level(msg: &str) -> LogLevel {
    let upper = msg.to_uppercase();
    if let Some(caps) = syslog_level_re().captures(&upper) {
        match caps.get(1).map(|m| m.as_str()) {
            Some("CRITICAL")       => LogLevel::Critical,
            Some("ERROR")          => LogLevel::Error,
            Some("WARNING" | "WARN") => LogLevel::Warning,
            Some("DEBUG")          => LogLevel::Debug,
            _                      => LogLevel::Info,
        }
    } else {
        LogLevel::Info
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  JSON Parser  (structured logs like Logstash / Bunyan / Winston)
// ─────────────────────────────────────────────────────────────────────────────

pub struct JsonParser;

impl Parser for JsonParser {
    fn source(&self) -> LogSource {
        LogSource::Json
    }

    fn parse_line(&self, line: &str) -> Result<LogEntry, AppError> {
        let v: serde_json::Value = serde_json::from_str(line)
            .map_err(|e| AppError::ParseError(format!("Invalid JSON: {}", e)))?;

        let message = v
            .get("message")
            .or_else(|| v.get("msg"))
            .or_else(|| v.get("text"))
            .and_then(|m| m.as_str())
            .unwrap_or(line)
            .to_string();

        let level = v
            .get("level")
            .or_else(|| v.get("severity"))
            .and_then(|l| l.as_str())
            .map(parse_json_level)
            .unwrap_or(LogLevel::Info);

        let timestamp = v
            .get("timestamp")
            .or_else(|| v.get("time"))
            .or_else(|| v.get("@timestamp"))
            .and_then(|t| t.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(Utc::now);

        let ip          = v.get("ip").or_else(|| v.get("remote_addr")).and_then(|x| x.as_str()).map(str::to_string);
        let method      = v.get("method").and_then(|x| x.as_str()).map(str::to_string);
        let path        = v.get("path").or_else(|| v.get("url")).and_then(|x| x.as_str()).map(str::to_string);
        let status_code = v.get("status").or_else(|| v.get("status_code")).and_then(|x| x.as_i64()).map(|s| s as i32);
        let bytes       = v.get("bytes").or_else(|| v.get("content_length")).and_then(|x| x.as_i64());
        let rt          = v.get("response_time").or_else(|| v.get("duration_ms")).and_then(|x| x.as_f64());

        Ok(LogEntry {
            id:               Uuid::new_v4(),
            timestamp,
            source:           LogSource::Json,
            level,
            ip,
            method,
            path,
            status_code,
            bytes,
            response_time_ms: rt,
            message,
            raw:              line.to_string(),
        })
    }
}

fn parse_json_level(s: &str) -> LogLevel {
    match s.to_uppercase().as_str() {
        "CRITICAL" | "FATAL" | "50" => LogLevel::Critical,
        "ERROR"    | "ERR"   | "40" => LogLevel::Error,
        "WARNING"  | "WARN"  | "30" => LogLevel::Warning,
        "DEBUG"                | "20" => LogLevel::Debug,
        _                            => LogLevel::Info,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Generic / Unknown Parser  (fallback — stores raw line as message)
// ─────────────────────────────────────────────────────────────────────────────

pub struct GenericParser;

impl Parser for GenericParser {
    fn source(&self) -> LogSource {
        LogSource::Unknown
    }

    fn parse_line(&self, line: &str) -> Result<LogEntry, AppError> {
        Ok(LogEntry::new(
            line.to_string(),
            line.to_string(),
            LogSource::Unknown,
            LogLevel::Info,
        ))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  File reader — returns iterator of parsed LogEntry
// ─────────────────────────────────────────────────────────────────────────────

pub fn parse_file(
    path: &std::path::Path,
    format: &str,
) -> Result<Vec<LogEntry>, AppError> {
    use std::io::{BufRead, BufReader};

    if !path.exists() {
        return Err(AppError::FileNotFound(path.display().to_string()));
    }

    let file    = std::fs::File::open(path)?;
    let reader  = BufReader::new(file);
    let mut entries: Vec<LogEntry> = Vec::new();
    let mut parser: Option<Box<dyn Parser>> = None;

    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }

        // Build parser from first real line if not already set
        if parser.is_none() {
            parser = Some(build_parser(format, &line));
        }

        match parser.as_ref().unwrap().parse_line(&line) {
            Ok(entry) => entries.push(entry),
            Err(e)    => tracing::warn!("Skipping unparseable line: {}", e),
        }
    }

    Ok(entries)
}
