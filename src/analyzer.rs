use std::collections::HashMap;

use crate::config::Config;
use crate::models::{Alert, AlertSeverity, LogEntry};
use regex::Regex;
use std::sync::OnceLock;

// ─────────────────────────────────────────────────────────────────────────────
//  Suspicious path patterns (SQL injection, path traversal, XSS, etc.)
// ─────────────────────────────────────────────────────────────────────────────

fn suspicious_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(union\s+select|1=1|'--|\.\./|\.\.\\|<script|%3Cscript|/etc/passwd|/etc/shadow|cmd\.exe|powershell|wget\s+http|curl\s+http|base64_decode|eval\(|system\(|exec\(|\bxp_cmdshell\b)",
        )
        .unwrap()
    })
}

fn path_traversal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:\.\./|\.\.\\|%2e%2e%2f|%252e%252e)").unwrap()
    })
}

// ─────────────────────────────────────────────────────────────────────────────
//  Alert types (string constants for consistent labelling)
// ─────────────────────────────────────────────────────────────────────────────

pub const ALERT_HIGH_ERROR_RATE:   &str = "HIGH_ERROR_RATE";
pub const ALERT_BRUTE_FORCE:       &str = "BRUTE_FORCE";
pub const ALERT_RAPID_REQUESTS:    &str = "RAPID_REQUESTS";
pub const ALERT_SUSPICIOUS_PATH:   &str = "SUSPICIOUS_PATH";
pub const ALERT_PATH_TRAVERSAL:    &str = "PATH_TRAVERSAL";
pub const ALERT_LARGE_RESPONSE:    &str = "LARGE_RESPONSE";
pub const ALERT_HIGH_LATENCY:      &str = "HIGH_LATENCY";

// ─────────────────────────────────────────────────────────────────────────────
//  AnomalyDetector
// ─────────────────────────────────────────────────────────────────────────────

pub struct AnomalyDetector {
    pub config: Config,
}

impl AnomalyDetector {
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    /// Run all detection rules over a full slice of entries.
    /// Returns a vec of Alerts (deduplicated).
    pub fn analyze(&self, entries: &[LogEntry]) -> Vec<Alert> {
        let mut alerts: Vec<Alert> = Vec::new();

        alerts.extend(self.detect_high_error_rate(entries));
        alerts.extend(self.detect_brute_force(entries));
        alerts.extend(self.detect_rapid_requests(entries));
        alerts.extend(self.detect_suspicious_paths(entries));
        alerts.extend(self.detect_large_responses(entries));
        alerts.extend(self.detect_high_latency(entries));

        // Sort by severity (Critical first)
        alerts.sort_by(|a, b| b.severity.cmp(&a.severity));
        alerts
    }

    // ── Rule 1: High server-error rate ───────────────────────────────────────
    // If the rolling window of `window_size` entries contains >threshold% 5xx
    fn detect_high_error_rate(&self, entries: &[LogEntry]) -> Vec<Alert> {
        let window = self.config.window_size;
        let threshold = self.config.error_rate_threshold;
        let mut alerts = Vec::new();

        for chunk in entries.windows(window) {
            let total   = chunk.len() as f64;
            let errors  = chunk.iter().filter(|e| e.is_server_error()).count() as f64;
            let rate    = errors / total;

            if rate >= threshold {
                let ips: Vec<String> = chunk
                    .iter()
                    .filter(|e| e.is_server_error())
                    .filter_map(|e| e.ip.clone())
                    .collect::<std::collections::HashSet<_>>()
                    .into_iter()
                    .collect();

                let severity = if rate >= 0.50 {
                    AlertSeverity::Critical
                } else if rate >= 0.35 {
                    AlertSeverity::High
                } else {
                    AlertSeverity::Medium
                };

                alerts.push(
                    Alert::new(
                        severity,
                        ALERT_HIGH_ERROR_RATE,
                        format!(
                            "Server error rate {:.1}% exceeds threshold {:.1}% in {} entries",
                            rate * 100.0,
                            threshold * 100.0,
                            window
                        ),
                        ips,
                        errors as usize,
                    )
                    .with_metadata(serde_json::json!({
                        "error_rate":  rate,
                        "threshold":   threshold,
                        "window_size": window,
                    })),
                );
                break; // One alert per analysis run to avoid flood
            }
        }
        alerts
    }

    // ── Rule 2: Brute-force detection ─────────────────────────────────────────
    // Same IP with >threshold 4xx responses in the window
    fn detect_brute_force(&self, entries: &[LogEntry]) -> Vec<Alert> {
        let window    = self.config.window_size;
        let threshold = self.config.brute_force_threshold;
        let mut alerts = Vec::new();

        for chunk in entries.windows(window) {
            let mut ip_4xx: HashMap<&str, usize> = HashMap::new();
            for entry in chunk {
                if entry.is_client_error() {
                    if let Some(ip) = &entry.ip {
                        *ip_4xx.entry(ip.as_str()).or_insert(0) += 1;
                    }
                }
            }

            for (ip, count) in &ip_4xx {
                if *count >= threshold {
                    alerts.push(
                        Alert::new(
                            AlertSeverity::High,
                            ALERT_BRUTE_FORCE,
                            format!(
                                "Possible brute-force: IP {} made {} client-error requests in {} entries",
                                ip, count, window
                            ),
                            vec![ip.to_string()],
                            *count,
                        )
                        .with_metadata(serde_json::json!({
                            "ip":        ip,
                            "count":     count,
                            "threshold": threshold,
                        })),
                    );
                }
            }
            if !alerts.is_empty() {
                break;
            }
        }
        alerts
    }

    // ── Rule 3: Rapid requests (rate limiting candidate) ──────────────────────
    fn detect_rapid_requests(&self, entries: &[LogEntry]) -> Vec<Alert> {
        let window    = self.config.window_size;
        let threshold = self.config.rapid_request_threshold;
        let mut alerts = Vec::new();

        for chunk in entries.windows(window) {
            let mut ip_counts: HashMap<&str, usize> = HashMap::new();
            for entry in chunk {
                if let Some(ip) = &entry.ip {
                    *ip_counts.entry(ip.as_str()).or_insert(0) += 1;
                }
            }

            for (ip, count) in &ip_counts {
                if *count >= threshold {
                    alerts.push(
                        Alert::new(
                            AlertSeverity::Medium,
                            ALERT_RAPID_REQUESTS,
                            format!(
                                "IP {} made {} requests in a window of {} — possible scraper or DDoS",
                                ip, count, window
                            ),
                            vec![ip.to_string()],
                            *count,
                        )
                        .with_metadata(serde_json::json!({
                            "ip":        ip,
                            "count":     count,
                            "threshold": threshold,
                        })),
                    );
                }
            }
            if !alerts.is_empty() {
                break;
            }
        }
        alerts
    }

    // ── Rule 4: Suspicious path patterns ──────────────────────────────────────
    fn detect_suspicious_paths(&self, entries: &[LogEntry]) -> Vec<Alert> {
        let mut alerts = Vec::new();

        for entry in entries {
            let target = entry
                .path
                .as_deref()
                .unwrap_or(&entry.raw);

            if suspicious_re().is_match(target) {
                alerts.push(
                    Alert::new(
                        AlertSeverity::Critical,
                        ALERT_SUSPICIOUS_PATH,
                        format!(
                            "Suspicious pattern (SQLi/XSS/RCE) detected in request: {}",
                            &target[..target.len().min(120)]
                        ),
                        entry.ip.clone().into_iter().collect(),
                        1,
                    )
                    .with_metadata(serde_json::json!({
                        "path":   target,
                        "ip":     entry.ip,
                        "status": entry.status_code,
                    })),
                );
            } else if path_traversal_re().is_match(target) {
                alerts.push(
                    Alert::new(
                        AlertSeverity::High,
                        ALERT_PATH_TRAVERSAL,
                        format!("Path traversal attempt: {}", &target[..target.len().min(120)]),
                        entry.ip.clone().into_iter().collect(),
                        1,
                    )
                    .with_metadata(serde_json::json!({
                        "path": target,
                        "ip":   entry.ip,
                    })),
                );
            }
        }

        // Deduplicate by IP to avoid flooding
        alerts.dedup_by(|a, b| a.affected_ips == b.affected_ips && a.alert_type == b.alert_type);
        alerts
    }

    // ── Rule 5: Large response bodies ─────────────────────────────────────────
    fn detect_large_responses(&self, entries: &[LogEntry]) -> Vec<Alert> {
        let threshold_bytes = self.config.large_response_bytes;
        entries
            .iter()
            .filter(|e| e.bytes.unwrap_or(0) > threshold_bytes)
            .map(|e| {
                Alert::new(
                    AlertSeverity::Low,
                    ALERT_LARGE_RESPONSE,
                    format!(
                        "Unusually large response: {} bytes for {} {}",
                        e.bytes.unwrap_or(0),
                        e.method.as_deref().unwrap_or("?"),
                        e.path.as_deref().unwrap_or("?")
                    ),
                    e.ip.clone().into_iter().collect(),
                    1,
                )
                .with_metadata(serde_json::json!({
                    "bytes":     e.bytes,
                    "path":      e.path,
                    "threshold": threshold_bytes,
                }))
            })
            .collect()
    }

    // ── Rule 6: High latency responses ────────────────────────────────────────
    fn detect_high_latency(&self, entries: &[LogEntry]) -> Vec<Alert> {
        let threshold_ms = self.config.high_latency_ms;
        entries
            .iter()
            .filter(|e| e.response_time_ms.unwrap_or(0.0) > threshold_ms)
            .map(|e| {
                Alert::new(
                    AlertSeverity::Medium,
                    ALERT_HIGH_LATENCY,
                    format!(
                        "High latency {:.0}ms on {} {}",
                        e.response_time_ms.unwrap_or(0.0),
                        e.method.as_deref().unwrap_or("?"),
                        e.path.as_deref().unwrap_or("?")
                    ),
                    e.ip.clone().into_iter().collect(),
                    1,
                )
                .with_metadata(serde_json::json!({
                    "latency_ms": e.response_time_ms,
                    "path":       e.path,
                    "threshold":  threshold_ms,
                }))
            })
            .collect()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Unit tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{LogEntry, LogLevel, LogSource};
    use uuid::Uuid;
    use chrono::Utc;

    fn make_entry(status: i32, ip: &str, path: &str) -> LogEntry {
        LogEntry {
            id:               Uuid::new_v4(),
            timestamp:        Utc::now(),
            source:           LogSource::Nginx,
            level:            LogLevel::from_status(status),
            ip:               Some(ip.to_string()),
            method:           Some("GET".to_string()),
            path:             Some(path.to_string()),
            status_code:      Some(status),
            bytes:            Some(512),
            response_time_ms: None,
            message:          format!("GET {} {}", path, status),
            raw:              String::new(),
        }
    }

    fn default_config() -> Config {
        Config::from_env().unwrap()
    }

    #[test]
    fn test_high_error_rate() {
        let cfg = default_config();
        let detector = AnomalyDetector::new(cfg.clone());
        let mut entries = vec![make_entry(200, "1.1.1.1", "/"); 70];
        entries.extend(vec![make_entry(500, "2.2.2.2", "/api"); 30]);
        let alerts = detector.analyze(&entries);
        assert!(alerts.iter().any(|a| a.alert_type == ALERT_HIGH_ERROR_RATE));
    }

    #[test]
    fn test_suspicious_path() {
        let cfg = default_config();
        let detector = AnomalyDetector::new(cfg);
        let entries = vec![make_entry(200, "10.0.0.1", "/search?q=1' UNION SELECT * FROM users--")];
        let alerts = detector.analyze(&entries);
        assert!(alerts.iter().any(|a| a.alert_type == ALERT_SUSPICIOUS_PATH));
    }

    #[test]
    fn test_path_traversal() {
        let cfg = default_config();
        let detector = AnomalyDetector::new(cfg);
        let entries = vec![make_entry(404, "10.0.0.1", "/../../../etc/passwd")];
        let alerts = detector.analyze(&entries);
        assert!(alerts.iter().any(|a| a.alert_type == ALERT_PATH_TRAVERSAL));
    }
}
