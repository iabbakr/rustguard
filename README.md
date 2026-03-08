# ⚡ RustGuard

> **High-performance log parser, anomaly detector & real-time security alerting system** — built in Rust with Actix-Web, PostgreSQL, and Apache Kafka.

[![Rust](https://img.shields.io/badge/rust-1.83%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED?logo=docker)](docker-compose.yml)
[![Actix-Web](https://img.shields.io/badge/actix--web-4-green)](https://actix.rs/)

RustGuard ingests Nginx, Syslog, and structured JSON logs at scale, runs a suite of real-time anomaly detection rules, persists everything to PostgreSQL, and streams security alerts to Kafka — all through a single binary with four sub-commands.

---

## Table of Contents

- [Features](#features)
- [Anomaly Detection Rules](#anomaly-detection-rules)
- [Architecture](#architecture)
- [Project Structure](#project-structure)
- [Quick Start](#quick-start)
  - [Option A — Docker (recommended)](#option-a--docker-recommended)
  - [Option B — Local Development](#option-b--local-development)
- [CLI Usage](#cli-usage)
- [REST API Reference](#rest-api-reference)
- [Configuration](#configuration)
- [Running Tests](#running-tests)
- [Tech Stack](#tech-stack)
- [License](#license)

---

## Features

| Capability | Detail |
|---|---|
| **Multi-format Parsing** | Nginx combined log, Syslog (RFC 3164), structured JSON (Logstash / Bunyan / Winston) |
| **Auto-detection** | Detects log format from the first line — no manual flag needed |
| **Anomaly Detection** | 6 configurable rule categories covering rate spikes, attack patterns, and performance regressions |
| **Kafka Streaming** | Real-time alert publishing via `rdkafka` — feature-gated; compiles cleanly without Kafka |
| **REST API** | Full Actix-Web 4 API for log ingestion, querying, filtering, and aggregate statistics |
| **PostgreSQL + sqlx** | Persistent storage with compile-time query checking, bulk inserts, auto-migrations, and a materialized hourly-error-rate view |
| **CLI Modes** | `parse`, `analyze`, `serve`, and `watch` (real-time tail of a live log file) |
| **Docker** | Multi-stage Dockerfile + complete `docker-compose` stack (Postgres, Zookeeper, Kafka, Kafka UI, API) |
| **Zero-cost Kafka Stub** | When compiled without the `kafka` feature, all Kafka calls become no-ops — no runtime penalty |

---

## Anomaly Detection Rules

All thresholds are configurable via environment variables (see [Configuration](#configuration)).

| Rule | Trigger | Default Threshold | Severity |
|---|---|---|---|
| `HIGH_ERROR_RATE` | Rolling window contains >20% 5xx responses | 20% of `WINDOW_SIZE` entries | Medium → Critical |
| `BRUTE_FORCE` | Same IP accumulates 40+ 4xx responses in window | `BRUTE_FORCE_THRESHOLD=40` | High |
| `RAPID_REQUESTS` | Same IP makes 200+ requests in window (scraper / DDoS signal) | `RAPID_REQUEST_THRESHOLD=200` | Medium |
| `SUSPICIOUS_PATH` | SQLi, XSS, RCE, or shell-injection patterns matched in request URL | Regex-based | **Critical** |
| `PATH_TRAVERSAL` | `../` or URL-encoded equivalents detected in request path | Regex-based | High |
| `LARGE_RESPONSE` | Response body exceeds 10 MB | `LARGE_RESPONSE_BYTES=10485760` | Low |
| `HIGH_LATENCY` | Response time exceeds 5 seconds | `HIGH_LATENCY_MS=5000.0` | Medium |

The detector uses a **sliding window** approach over the most recent `WINDOW_SIZE` log entries, emitting at most one alert per rule category per analysis run to prevent alert flooding.

---

## Architecture

```
  ┌─────────────────────────────────────────────────────────────────┐
  │                         RustGuard Binary                        │
  │                                                                 │
  │  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌───────────────┐  │
  │  │  parse   │  │ analyze  │  │  serve   │  │    watch      │  │
  │  └────┬─────┘  └────┬─────┘  └────┬─────┘  └──────┬────────┘  │
  │       │              │              │                │           │
  │       ▼              ▼              ▼                ▼           │
  │  ┌─────────────────────────────────────────────────────────┐    │
  │  │                     parser.rs                           │    │
  │  │   NginxParser │ SyslogParser │ JsonParser │ GenericParser│    │
  │  └──────────────────────────┬──────────────────────────────┘    │
  │                             │  Vec<LogEntry>                     │
  │                             ▼                                    │
  │  ┌──────────────────────────────────────────────────────────┐   │
  │  │                    analyzer.rs                           │   │
  │  │  HIGH_ERROR_RATE │ BRUTE_FORCE │ RAPID_REQUESTS │ ...   │   │
  │  └───────────────────────────┬──────────────────────────────┘   │
  │                              │  Vec<Alert>                       │
  │              ┌───────────────┼───────────────┐                  │
  │              ▼               ▼               ▼                  │
  │         db.rs (sqlx)   kafka.rs        api.rs (HTTP)            │
  │         PostgreSQL     Kafka topic     REST endpoints            │
  └─────────────────────────────────────────────────────────────────┘
```

---

## Project Structure

```
rustguard/
├── src/
│   ├── main.rs        # Entry point — environment init, CLI dispatch
│   ├── cli.rs         # Clap 4 subcommands + coloured terminal output
│   ├── config.rs      # Typed config loaded from .env / environment
│   ├── error.rs       # Unified AppError (implements actix-web ResponseError)
│   ├── models.rs      # LogEntry, Alert, AlertSeverity, DTOs
│   ├── parser.rs      # Nginx / Syslog / JSON / Generic parsers + auto-detection
│   ├── analyzer.rs    # AnomalyDetector — 6 rule categories, unit-tested
│   ├── kafka.rs       # KafkaProducer (feature-gated; no-op stub when disabled)
│   ├── db.rs          # PostgreSQL CRUD, bulk insert, stats queries (sqlx)
│   └── api.rs         # Actix-Web REST API + shared AppState
├── migrations/
│   └── 001_initial.sql        # Auto-applied on server startup via sqlx::migrate!()
├── scripts/
│   └── generate_sample_logs.sh  # Generates realistic nginx logs for testing
├── Cargo.toml
├── Dockerfile           # Multi-stage build (builder → debian-slim runtime)
├── docker-compose.yml   # Full stack: Postgres, Zookeeper, Kafka, Kafka UI, API
├── .env.example
└── README.md
```

---

## Quick Start

### Option A — Docker (recommended)

No local Rust or Postgres installation required.

```bash
git clone https://github.com/your-username/rustguard
cd rustguard

# Start Postgres + Zookeeper + Kafka + Kafka UI + RustGuard API
docker compose up -d

# Stream logs
docker compose logs -f rustguard
```

| Service | URL |
|---|---|
| RustGuard API | http://localhost:8080/api/v1/health |
| Kafka UI | http://localhost:8090 |
| PostgreSQL | localhost:5432 |

---

### Option B — Local Development

**Prerequisites**

- Rust 1.83+ — `rustup update`
- PostgreSQL 14+
- (Optional) Kafka — the binary compiles and runs fine without it
- System libraries for `rdkafka` (only needed with Kafka feature):

```bash
# Ubuntu / Debian
sudo apt install cmake libssl-dev pkg-config libsasl2-dev

# macOS
brew install cmake openssl
```

**Setup**

```bash
# 1. Clone
git clone https://github.com/your-username/rustguard && cd rustguard

# 2. Configure environment
cp .env.example .env
# Edit .env — set DATABASE_URL and optionally KAFKA_BROKERS

# 3. Create the database
createdb rustguard

# 4a. Build WITH Kafka support (requires cmake + libssl-dev)
cargo build --release

# 4b. Build WITHOUT Kafka (simpler setup, no cmake required)
cargo build --release --no-default-features

# 5. Verify
./target/release/rustguard --help
```

---

## CLI Usage

### Generate sample logs

```bash
chmod +x scripts/generate_sample_logs.sh
./scripts/generate_sample_logs.sh > sample.log
```

The script produces ~800 lines mixing normal traffic, 5xx errors, brute-force 401s, SQLi payloads, and path traversal attempts.

---

### `parse` — inspect structured entries

```bash
# Auto-detect format, show first 50 entries in table view
rustguard parse --file sample.log

# Show only errors and above
rustguard parse --file sample.log --level error

# Unlimited entries as JSON (pipe-friendly)
rustguard parse --file sample.log --output json --limit 0 | jq .

# Force a specific format
rustguard parse --file /var/log/nginx/access.log --format nginx
```

---

### `analyze` — detect anomalies

```bash
# Print alerts to terminal
rustguard analyze --file sample.log

# Publish alerts to Kafka as well
rustguard analyze --file sample.log --kafka

# JSON output for downstream tooling
rustguard analyze --file sample.log --output json
```

---

### `serve` — start the REST API

```bash
rustguard serve --port 8080 --workers 4
```

Runs database migrations automatically on startup.

---

### `watch` — real-time tail + alerting

```bash
# Watch a live nginx log and alert on anomalies
rustguard watch --file /var/log/nginx/access.log

# Stream alerts to Kafka simultaneously
rustguard watch --file /var/log/nginx/access.log --kafka
```

Uses `notify` (inotify on Linux, FSEvents on macOS) to tail only new lines — zero polling overhead.

---

## REST API Reference

Base URL: `http://localhost:8080/api/v1`

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Service health — DB ping + Kafka status |
| `GET` | `/stats` | Error rate, top IPs, top paths, status distribution |
| `POST` | `/logs` | Ingest a single raw log line |
| `POST` | `/logs/batch` | Ingest an array of raw log lines |
| `GET` | `/logs` | List logs (filterable by level, source, IP, status range) |
| `GET` | `/logs/{id}` | Fetch a single log entry by UUID |
| `GET` | `/alerts` | List all detected alerts (latest 100) |
| `GET` | `/alerts/{id}` | Fetch a single alert by UUID |
| `POST` | `/analyze` | Re-run anomaly detection on the most recent log window |

### Ingest a single log line

```bash
curl -X POST http://localhost:8080/api/v1/logs \
  -H "Content-Type: application/json" \
  -d '{
    "line": "192.168.1.1 - - [01/Jan/2025:12:00:00 +0000] \"GET /api/users HTTP/1.1\" 200 512",
    "format": "nginx"
  }'
```

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "level": "INFO",
  "source": "nginx",
  "alerts": 0
}
```

### Ingest a batch

```bash
curl -X POST http://localhost:8080/api/v1/logs/batch \
  -H "Content-Type: application/json" \
  -d '{
    "format": "nginx",
    "lines": [
      "10.0.0.1 - - [01/Jan/2025:12:00:01 +0000] \"GET /login HTTP/1.1\" 401 128",
      "10.0.0.1 - - [01/Jan/2025:12:00:02 +0000] \"GET /login HTTP/1.1\" 401 128"
    ]
  }'
```

### Query logs with filters

```bash
# All 5xx errors from a specific IP, most recent 20
curl "http://localhost:8080/api/v1/logs?status_min=500&ip=10.0.0.1&limit=20"

# Only WARNING and above
curl "http://localhost:8080/api/v1/logs?level=warning&limit=50"
```

### Stats snapshot

```bash
curl http://localhost:8080/api/v1/stats | jq .
```

```json
{
  "total_logs":   8420,
  "total_alerts": 14,
  "error_rate":   0.187,
  "top_ips": [
    { "ip": "185.220.101.50", "count": 312 }
  ],
  "top_paths": [
    { "path": "/api/users", "count": 1204 }
  ],
  "status_dist": [
    { "status_code": 200, "count": 6700 },
    { "status_code": 500, "count": 1120 }
  ]
}
```

---

## Configuration

Copy `.env.example` to `.env` and adjust as needed. All values can also be set as real environment variables (Docker, systemd, Kubernetes, etc.).

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | *(required)* | PostgreSQL connection string |
| `KAFKA_BROKERS` | `localhost:9092` | Kafka bootstrap servers |
| `KAFKA_ALERT_TOPIC` | `rustguard.alerts` | Topic name for streamed alerts |
| `SERVER_HOST` | `0.0.0.0` | API bind address |
| `SERVER_PORT` | `8080` | API listen port |
| `SERVER_WORKERS` | `4` | Actix-Web worker thread count |
| `ERROR_RATE_THRESHOLD` | `0.20` | Fraction of 5xx responses to trigger alert |
| `BRUTE_FORCE_THRESHOLD` | `40` | 4xx count per IP within window |
| `RAPID_REQUEST_THRESHOLD` | `200` | Total requests per IP within window |
| `WINDOW_SIZE` | `100` | Sliding window size (number of log entries) |
| `LARGE_RESPONSE_BYTES` | `10485760` | 10 MB — flag responses larger than this |
| `HIGH_LATENCY_MS` | `5000.0` | Flag responses slower than 5 seconds |
| `RUST_LOG` | `rustguard=info` | Tracing/log filter (supports `debug`, `trace`) |

---

## Running Tests

```bash
# All unit tests (parser correctness, detection rules)
cargo test

# With stdout — useful when debugging detection thresholds
cargo test -- --nocapture

# Single test module
cargo test analyzer::tests
```

The test suite covers high error rate detection, SQLi pattern matching, and path traversal detection using synthetic log entries generated in-process (no external dependencies required).

---

## Tech Stack

| Layer | Technology | Reason |
|---|---|---|
| Language | **Rust 1.83** | Memory safety, zero-cost abstractions, single binary |
| HTTP | **Actix-Web 4** | Among the fastest async HTTP frameworks in any language |
| Database | **PostgreSQL** + **sqlx** | Async, compile-time query verification, auto-migrations |
| Streaming | **rdkafka** (librdkafka bindings) | Production-grade Kafka client; feature-gated |
| CLI | **Clap 4** (derive API) | Ergonomic subcommand parsing with generated help text |
| Async runtime | **Tokio** | De-facto standard for async Rust |
| Pattern matching | **regex** + `OnceLock` | Compiled-once regexes; zero per-request overhead |
| Serialization | **Serde** + **serde_json** | Zero-copy JSON for API responses and Kafka payloads |
| Terminal output | **colored** + **indicatif** | Coloured severity labels, spinner progress bars |
| File watching | **notify** | Cross-platform inotify/FSEvents abstraction |
| Error handling | **thiserror** + **anyhow** | Typed errors with automatic `ResponseError` impl |
| Containerization | **Docker** multi-stage + **docker-compose** | Builder → 80 MB debian-slim runtime image |

---

## License

MIT — see [LICENSE](LICENSE)
