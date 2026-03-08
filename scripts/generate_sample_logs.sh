#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  generate_sample_logs.sh
#  Generates a realistic mixed nginx access log for testing RustGuard.
#  Usage: ./scripts/generate_sample_logs.sh > sample.log
# ─────────────────────────────────────────────────────────────────────────────

PATHS=("/api/users" "/api/orders" "/api/products" "/static/app.js" "/login" "/health" "/api/v1/data" "/checkout")
METHODS=("GET" "POST" "PUT" "DELETE")
STATUS_NORMAL=(200 200 200 200 201 204 301 304)
STATUS_ERROR=(400 401 403 404 429 500 502 503)
IPS=("192.168.1.10" "10.0.0.5" "203.0.113.4" "198.51.100.7" "172.16.0.3")
ATTACKER_IP="185.220.101.50"

generate_line() {
    local ip=$1
    local method=${METHODS[$RANDOM % ${#METHODS[@]}]}
    local path=${PATHS[$RANDOM % ${#PATHS[@]}]}
    local status=$2
    local bytes=$((RANDOM % 5000 + 200))
    local date=$(date +'%d/%b/%Y:%H:%M:%S +0000')
    echo "$ip - - [$date] \"$method $path HTTP/1.1\" $status $bytes \"-\" \"Mozilla/5.0\""
}

# 600 normal requests
for i in $(seq 1 600); do
    ip=${IPS[$RANDOM % ${#IPS[@]}]}
    status=${STATUS_NORMAL[$RANDOM % ${#STATUS_NORMAL[@]}]}
    generate_line "$ip" "$status"
done

# 150 server errors (should trigger HIGH_ERROR_RATE)
for i in $(seq 1 150); do
    ip=${IPS[$RANDOM % ${#IPS[@]}]}
    generate_line "$ip" "500"
done

# 50 brute-force-style 401s from attacker IP
for i in $(seq 1 50); do
    generate_line "$ATTACKER_IP" "401"
done

# 5 SQLi attempts
for i in $(seq 1 5); do
    date=$(date +'%d/%b/%Y:%H:%M:%S +0000')
    echo "$ATTACKER_IP - - [$date] \"GET /api/users?id=1'+UNION+SELECT+*+FROM+users-- HTTP/1.1\" 200 512 \"-\" \"sqlmap/1.7\""
done

# 2 path traversal attempts
for i in $(seq 1 2); do
    date=$(date +'%d/%b/%Y:%H:%M:%S +0000')
    echo "$ATTACKER_IP - - [$date] \"GET /../../etc/passwd HTTP/1.1\" 404 0 \"-\" \"curl/7.68\""
done
