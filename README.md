# ⚡ RustGuard CLI

**High-performance log parser & real-time anomaly detector** — built in Rust with Actix-Web and Kafka.

> Built to demonstrate Rust systems programming, async I/O, security-domain expertise,
> and production-grade infrastructure tooling.

---

## Features

| Capability | Detail |
|---|---|
| **Multi-format Parsing** | Nginx combined, Syslog (RFC 3164), JSON (Logstash/Bunyan/Winston) |
| **Auto-detection** | Detects log format from first line automatically |
| **Anomaly Detection** | 6 rule categories with configurable thresholds (see below) |
| **Kafka Streaming** | Real-time alert publishing via `rdkafka` (feature-gated) |
| **REST API** | Full Actix-Web API for log ingestion, querying, and stats |
| **PostgreSQL** | Persistent storage with sqlx, auto-migrations, materialized views |
| **CLI Modes** | `parse`, `analyze`, `serve`, `watch` (real-time tail) |
| **Docker** | Multi-stage Dockerfile + full `docker-compose` stack |

---

## Anomaly Detection Rules

| Rule | Trigger | Severity |
|---|---|---|
| `HIGH_ERROR_RATE` | >20% of requests in window are 5xx | Medium → Critical |
| `BRUTE_FORCE` | Same IP hits 40+ 4xx in window | High |
| `RAPID_REQUESTS` | Same IP makes 200+ requests in window | Medium |
| `SUSPICIOUS_PATH` | SQLi, XSS, RCE patterns in URL | **Critical** |
| `PATH_TRAVERSAL` | `../` sequences in URL | High |
| `LARGE_RESPONSE` | Response body > 10 MB | Low |
| `HIGH_LATENCY` | Response time > 5 seconds | Medium |

All thresholds are configurable via environment variables.

---

## Project Structure

```
rustguard/
├── src/
│   ├── main.rs        # Entry point — CLI dispatch
│   ├── cli.rs         # Clap subcommands + pretty terminal output
│   ├── config.rs      # Config from .env / environment
│   ├── error.rs       # Unified AppError (actix-web ResponseError)
│   ├── models.rs      # LogEntry, Alert, DTOs
│   ├── parser.rs      # Nginx / Syslog / JSON / Generic parsers
│   ├── analyzer.rs    # AnomalyDetector with 6 rule categories
│   ├── kafka.rs       # KafkaProducer (feature-gated, no-op stub otherwise)
│   ├── db.rs          # PostgreSQL CRUD + stats queries (sqlx)
│   └── api.rs         # Actix-Web REST API + AppState
├── migrations/
│   └── 001_initial.sql
├── scripts/
│   └── generate_sample_logs.sh
├── Cargo.toml
├── Dockerfile
├── docker-compose.yml
└── .env.example
```

---

## Quick Start

### Option A — Docker (recommended)

```bash
git clone https://github.com/your-username/rustguard
cd rustguard

# Spin up Postgres + Kafka + RustGuard API
docker compose up -d

# Tail logs
docker compose logs -f rustguard
```

API will be available at `http://localhost:8080/api/v1/health`.  
Kafka UI at `http://localhost:8090`.

---

### Option B — Local Development

**Prerequisites:**
- Rust 1.79+  (`rustup update`)
- PostgreSQL 14+
- (Optional) Kafka — skip with `--no-default-features`
- `cmake` and `libssl-dev` (for Kafka):
  ```bash
  # Ubuntu / Debian
  sudo apt install cmake libssl-dev pkg-config libsasl2-dev
  
  # macOS
  brew install cmake openssl
  ```

**Setup:**

```bash
# 1. Clone and enter
git clone https://github.com/your-username/rustguard && cd rustguard

# 2. Configure environment
cp .env.example .env
# Edit .env with your DATABASE_URL and Kafka settings

# 3. Create database
createdb rustguard

# 4a. Build WITH Kafka support (default)
cargo build --release

# 4b. Build WITHOUT Kafka (simpler, no cmake required)
cargo build --release --no-default-features

# 5. The binary is now at:
./target/release/rustguard --help
```

---

## CLI Usage

### Generate sample logs

```bash
chmod +x scripts/generate_sample_logs.sh
./scripts/generate_sample_logs.sh > sample.log
```

### Parse a log file

```bash
# Auto-detect format, show first 50 entries as table
rustguard parse --file sample.log

# Only show errors
rustguard parse --file sample.log --level error

# Output as JSON
rustguard parse --file sample.log --output json | jq .
```

### Analyze for anomalies

```bash
# Analyze and print alerts
rustguard analyze --file sample.log

# Analyze and stream alerts to Kafka
rustguard analyze --file sample.log --kafka

# Force nginx format
rustguard analyze --file /var/log/nginx/access.log --format nginx
```

### Start the REST API

```bash
rustguard serve --port 8080 --workers 4
```

### Watch a file in real-time

```bash
# Tail /var/log/nginx/access.log and alert on anomalies
rustguard watch --file /var/log/nginx/access.log

# With Kafka streaming
rustguard watch --file /var/log/nginx/access.log --kafka
```

---

## REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/v1/health` | Health check (DB + Kafka status) |
| GET | `/api/v1/stats` | Error rate, top IPs, status distribution |
| POST | `/api/v1/logs` | Ingest a single log line |
| POST | `/api/v1/logs/batch` | Ingest multiple lines |
| GET | `/api/v1/logs` | List logs (filter by level, IP, status) |
| GET | `/api/v1/logs/{id}` | Get log by UUID |
| GET | `/api/v1/alerts` | List detected alerts |
| GET | `/api/v1/alerts/{id}` | Get alert by UUID |
| POST | `/api/v1/analyze` | Trigger re-analysis on recent logs |

### Example: Ingest a log line

```bash
curl -X POST http://localhost:8080/api/v1/logs \
  -H "Content-Type: application/json" \
  -d '{
    "line": "192.168.1.1 - - [01/Jan/2025:12:00:00 +0000] \"GET /api/users HTTP/1.1\" 200 512",
    "format": "nginx"
  }'
```

### Example: Query logs with filters

```bash
curl "http://localhost:8080/api/v1/logs?level=error&status_min=500&limit=20"
```

### Example: Get stats

```bash
curl http://localhost:8080/api/v1/stats | jq .
```

---

## Running Tests

```bash
# Unit tests (analyzer rules, parser correctness)
cargo test

# With output
cargo test -- --nocapture
```

---

## Configuration

All thresholds configurable via `.env` or environment variables:

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | `postgres://...` | PostgreSQL connection string |
| `KAFKA_BROKERS` | `localhost:9092` | Kafka bootstrap servers |
| `KAFKA_ALERT_TOPIC` | `rustguard.alerts` | Topic for alert messages |
| `SERVER_PORT` | `8080` | API listen port |
| `ERROR_RATE_THRESHOLD` | `0.20` | % of 5xx to trigger alert |
| `BRUTE_FORCE_THRESHOLD` | `40` | 4xx count per IP in window |
| `RAPID_REQUEST_THRESHOLD` | `200` | Total requests per IP in window |
| `WINDOW_SIZE` | `100` | Sliding window (# entries) |
| `LARGE_RESPONSE_BYTES` | `10485760` | 10 MB |
| `HIGH_LATENCY_MS` | `5000.0` | 5 seconds |

---

## Tech Stack

- **Rust** — systems language; memory safety without GC
- **Actix-Web 4** — async HTTP framework (among the fastest in any language)
- **sqlx** — async PostgreSQL, compile-time query checking
- **rdkafka** — librdkafka Rust bindings for Kafka production
- **Clap 4** — derive-based CLI
- **Tokio** — async runtime
- **Regex** — compiled-once pattern matching for detection rules
- **Serde** — zero-copy JSON serialization

---

## License

MIT — see [LICENSE](LICENSE)
