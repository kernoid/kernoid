#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Tries kernoid's SAML 2.0 against pysaml2, in both roles (scripts/saml-check.py): as the identity provider of a service
# and as the service of an identity provider – logins in both bindings, encrypted assertions, logins that begin at
# kernoid, single logout through the browser in both bindings and by SOAP without one. This checkout's binary serves a
# fresh database in the PostgreSQL of DATABASE_URL (a role that may create databases) on http://saml.localhost:$PORT
# (18390 unless set); the counterpart listens on the port after it.
#
#   scripts/saml-check.sh [BINARY]
#
# BINARY defaults to target/debug/kernoid. Needs curl, openssl, xmlsec1, psql – or PSQL, as scripts/client-check.sh –,
# and in PYTHON (python3 unless set) pysaml2 and requests.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
binary=$(cd "$root" && realpath "${1:-${CARGO_TARGET_DIR:-target}/debug/kernoid}")
admin=${DATABASE_URL:?"DATABASE_URL: a PostgreSQL role that may create databases"}
port=${PORT:-18390}
name="kernoid_saml_$$"
url="${admin%/*}/$name"
work=$(mktemp -d)
password=$(openssl rand -hex 16)
server=""

cleanup() {
    [ -n "$server" ] && kill "$server" 2>/dev/null && wait "$server" 2>/dev/null
    sql "DROP DATABASE IF EXISTS $name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
fail() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }
sql() {
    if [ -n "${PSQL:-}" ]; then $PSQL -qc "$1"; else psql "$admin" -qc "$1"; fi
}

sql "CREATE DATABASE $name" >/dev/null
cat >"$work/config.toml" <<TOML
roles = ["api", "worker"]

[http]
listen = "127.0.0.1:$port"
public_scheme = "http"
public_port = $port

[database]
url = "$url"
migrate_url = "$url"

[blob]
kind = "memory"

[encryption]
main_key = "$(openssl rand -hex 32)"

[outbound]
allow_private_networks = true
TOML
kernoid() { "$binary" --config "$work/config.toml" "$@"; }
cli() { kernoid "$@" | tail -n 1; }

kernoid migrate >/dev/null
instance=$(cli instance add --name SAML --domain saml.localhost)
tenant=$(cli tenant add "$instance" --name Firma)
cli tenant add-domain "$tenant" firma.test >/dev/null
cli tenant verify-domain "$tenant" firma.test --trust >/dev/null
account=$(cli account add "$tenant" alice@firma.test --name "Alice Muster")
printf '%s\n' "$password" | kernoid account password "$account" >/dev/null
cli tenant grant "$tenant" --account "$account" --role tenant_admin >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=counterpart \
    -keyout "$work/key.pem" -out "$work/certificate.pem" 2>/dev/null

"$binary" --config "$work/config.toml" serve >"$work/server.log" 2>&1 &
server=$!
for _ in $(seq 1 60); do
    curl -fsS "http://127.0.0.1:$port/readyz" >/dev/null 2>&1 && break
    sleep 1
done
curl -fsS "http://127.0.0.1:$port/readyz" >/dev/null || { tail -n 30 "$work/server.log"; fail "kernoid did not get ready"; }

KERNOID_TEST_PASSWORD="$password" "${PYTHON:-python3}" "$root/scripts/saml-check.py" "$port" "$work" \
    || { tail -n 30 "$work/server.log"; fail "SAML with pysaml2"; }
