-- RustGuard — initial schema
-- Run automatically via sqlx::migrate!() on server startup

-- ─────────────────────────────────────────────────────────────────────────────
--  Log Entries
-- ─────────────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS log_entries (
    id               UUID        PRIMARY KEY,
    timestamp        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source           TEXT        NOT NULL DEFAULT 'unknown',
    level            TEXT        NOT NULL DEFAULT 'info',
    ip               TEXT,
    method           TEXT,
    path             TEXT,
    status_code      INTEGER,
    bytes            BIGINT,
    response_time_ms DOUBLE PRECISION,
    message          TEXT        NOT NULL,
    raw              TEXT        NOT NULL,

    -- Partition-friendly index on time
    CONSTRAINT log_entries_valid_status CHECK (status_code IS NULL OR (status_code >= 100 AND status_code <= 599))
);

-- Indexes for common query patterns
CREATE INDEX IF NOT EXISTS idx_log_entries_timestamp   ON log_entries (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_log_entries_level       ON log_entries (level);
CREATE INDEX IF NOT EXISTS idx_log_entries_source      ON log_entries (source);
CREATE INDEX IF NOT EXISTS idx_log_entries_ip          ON log_entries (ip);
CREATE INDEX IF NOT EXISTS idx_log_entries_status_code ON log_entries (status_code);
CREATE INDEX IF NOT EXISTS idx_log_entries_path        ON log_entries (path text_pattern_ops);

-- ─────────────────────────────────────────────────────────────────────────────
--  Alerts
-- ─────────────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS alerts (
    id            UUID        PRIMARY KEY,
    timestamp     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    severity      TEXT        NOT NULL DEFAULT 'low',
    alert_type    TEXT        NOT NULL,
    description   TEXT        NOT NULL,
    affected_ips  JSONB       NOT NULL DEFAULT '[]',
    log_count     BIGINT      NOT NULL DEFAULT 0,
    metadata      JSONB       NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp  ON alerts (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity   ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_alert_type ON alerts (alert_type);

-- ─────────────────────────────────────────────────────────────────────────────
--  Materialized view: hourly error rates  (refreshed externally or via cron)
-- ─────────────────────────────────────────────────────────────────────────────

CREATE MATERIALIZED VIEW IF NOT EXISTS hourly_error_rates AS
SELECT
    DATE_TRUNC('hour', timestamp) AS hour,
    COUNT(*)                       AS total_requests,
    COUNT(*) FILTER (WHERE status_code >= 500) AS server_errors,
    ROUND(
        COUNT(*) FILTER (WHERE status_code >= 500)::NUMERIC
        / NULLIF(COUNT(*), 0) * 100, 2
    ) AS error_rate_pct
FROM log_entries
GROUP BY 1
ORDER BY 1 DESC;

CREATE UNIQUE INDEX IF NOT EXISTS idx_hourly_error_rates_hour
    ON hourly_error_rates (hour);
