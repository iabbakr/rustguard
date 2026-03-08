# ─── Stage 1: Builder ────────────────────────────────────────────────────────
# Use 'nightly' or 'latest' (for stable 1.83+)
FROM rust:1.88-bookworm as builder

# Build dependencies for rdkafka (cmake-build feature)
RUN apt-get update && apt-get install -y \
    cmake \
    libssl-dev \
    pkg-config \
    libsasl2-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Cache dependencies layer
COPY Cargo.toml Cargo.lock ./

# Create a dummy main.rs so Cargo can compile deps
RUN mkdir src && echo "fn main() {}" > src/main.rs
# Ignore errors if this fails; it's just for caching
RUN cargo build --release || true
RUN rm src/main.rs

# Now copy real source and compile
COPY src/       ./src/
COPY migrations ./migrations/

RUN cargo build --release

# ─── Stage 2: Runtime ────────────────────────────────────────────────────────
# Use bookworm-slim to match the builder's OS version
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y \
    libssl3 \
    ca-certificates \
    libsasl2-2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy binary
COPY --from=builder /app/target/release/rustguard .
# Copy migrations
COPY --from=builder /app/migrations ./migrations/

# Non-root user for security
RUN useradd -m rustguard && chown -R rustguard:rustguard /app
USER rustguard

EXPOSE 8080

ENTRYPOINT ["./rustguard"]
CMD ["serve", "--port", "8080"]