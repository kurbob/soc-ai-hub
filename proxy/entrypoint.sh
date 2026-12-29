#!/bin/sh
set -e

CERT_DIR="/etc/nginx/certs"
CERT_FILE="$CERT_DIR/cert.pem"
KEY_FILE="$CERT_DIR/key.pem"

mkdir -p "$CERT_DIR"

if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
    echo "[proxy] TLS certificate not found in $CERT_DIR — generating self-signed SAN certificate..."
    SAN_LIST="DNS:localhost,DNS:soc-hub,IP:127.0.0.1"
    if [ -n "$TLS_SAN" ]; then
        SAN_LIST="$SAN_LIST,$TLS_SAN"
    fi

    openssl req -x509 -nodes -newkey rsa:2048 -days 3650         -keyout "$KEY_FILE"         -out "$CERT_FILE"         -subj "/CN=soc-ai-hub/O=SOC/C=RU"         -addext "subjectAltName=$SAN_LIST"
    chmod 600 "$KEY_FILE"
    echo "[proxy] Self-signed TLS certificate generated with SAN: $SAN_LIST"
else
    echo "[proxy] Using existing TLS certificate from $CERT_DIR"
fi

export HTTPS_PORT="${HTTPS_PORT:-8443}"
envsubst '${HTTPS_PORT}' < /etc/nginx/templates/default.conf.template > /etc/nginx/conf.d/default.conf

exec nginx -g "daemon off;"
