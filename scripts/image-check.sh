#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Starts an image for the first time, the way someone running deploy/compose does, and uses it: kernoid's with PostgreSQL
# and Garage – set up with `kernoid bootstrap`, the login and the web app served, a message in over SMTP and read over
# JMAP, a file in and out over WebDAV –, the relay's by itself with a founding key.
#
#   scripts/image-check.sh kernoid|kernoid-relay [IMAGE]
#
# IMAGE is an image of this checkout (default kernoid:local or kernoid-relay:local, from `docker build -t kernoid:local .`
# and `docker build -t kernoid-relay:local -f deploy/relay/Dockerfile .`). Needs Docker with Compose, curl, jq and openssl;
# publishes on 127.0.0.1:$HTTP_PORT and :$SMTP_PORT (18180 and 12525 unless set), and leaves nothing behind.
set -euo pipefail

what=${1:?kernoid or kernoid-relay}
image=${2:-$what:local}
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
http_port=${HTTP_PORT:-18180}
smtp_port=${SMTP_PORT:-12525}
case "$what" in
kernoid) file=compose.yaml service=kernoid ports="[\"127.0.0.1:$http_port:8080\", \"127.0.0.1:$smtp_port:2525\"]" ;;
kernoid-relay) file=relay-alone.yaml service=relay ports="[\"127.0.0.1:$http_port:8480\"]" ;;
*) echo "kernoid or kernoid-relay, not $what" >&2; exit 2 ;;
esac

compose() {
    docker compose -p kernoid-image-check --project-directory "$work" --env-file "$work/.env" -f "$work/$file" \
        -f "$work/ports.yaml" "$@"
}
cleanup() {
    status=$?
    if [ "$status" != 0 ]; then compose logs --tail 50 >&2 || true; fi
    compose down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
step() { printf '== %s\n' "$*"; }
fail() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }
start() { # URL: starts it, and waits until it says that it is ready
    compose up -d
    for _ in $(seq 1 120); do
        curl -fsS "$1/readyz" >/dev/null 2>&1 && return 0
        sleep 1
    done
    fail "$what did not get ready"
}

cp -R "$root/deploy/compose/." "$work/"
# Other ports than the compose files' own, so that the check does not collide with a kernoid already running.
printf 'services:\n  %s:\n    ports: !override %s\n' "$service" "$ports" >"$work/ports.yaml"

if [ "$what" = kernoid-relay ]; then
    echo "KERNOID_RELAY_IMAGE=$image" >"$work/.env"
    step "$image starts"
    start "http://127.0.0.1:$http_port"
    step "a founding key"
    key=$(compose exec -T relay kernoid-relay keys add check)
    [ -n "$key" ] || fail "no founding key"
    echo "$image: OK"
    exit 0
fi

host=login.kernoid.localhost
base="http://$host:$http_port"
address=alice@firma.test
password=$(openssl rand -hex 16)
{
    echo "KERNOID_IMAGE=$image"
    for name in POSTGRES_PASSWORD KERNOID_OWNER_PASSWORD KERNOID_APP_PASSWORD; do echo "$name=$(openssl rand -hex 24)"; done
    for name in KERNOID_MAIN_KEY GARAGE_RPC_SECRET S3_SECRET_KEY; do echo "$name=$(openssl rand -hex 32)"; done
    echo "S3_ACCESS_KEY_ID=GK$(openssl rand -hex 12)"
} >"$work/.env"
web() { curl -fsS --resolve "$host:$http_port:127.0.0.1" "$@"; }

step "$image starts"
start "http://127.0.0.1:$http_port"
step "bootstrap"
administrator=$(compose exec -T kernoid kernoid bootstrap --host "$host" --domain firma.test \
    --administrator "$address" --json | jq -r .administrator)
printf '%s\n' "$password" | compose exec -T kernoid kernoid account password "$administrator" >/dev/null
step "the login and the web app are in the image"
for page in login app; do
    web -L "$base/$page/" | grep -qi '<script' || fail "/$page/ is not served"
done
step "a message over SMTP"
printf 'From: Bob <bob@remote.test>\r\nTo: %s\r\nSubject: The first one\r\nMessage-ID: <first@remote.test>\r\n\r\nHello.\r\n' \
    "$address" >"$work/mail.eml"
curl -fsS --url "smtp://127.0.0.1:$smtp_port" --mail-from bob@remote.test --mail-rcpt "$address" -T "$work/mail.eml"
session=$(web -L -u "$address:$password" "$base/.well-known/jmap")
account=$(jq -r '.primaryAccounts["urn:ietf:params:jmap:mail"]' <<<"$session")
answer=$(web -u "$address:$password" -H 'content-type: application/json' "$base/jmap/api" -d @- <<JSON
{"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [
  ["Email/query", {"accountId": "$account"}, "q"],
  ["Email/get", {"accountId": "$account", "properties": ["subject"],
    "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}}, "g"]]}
JSON
)
[ "$(jq -r '.methodResponses[1][1].list[0].subject' <<<"$answer")" = "The first one" ] || fail "the message: $answer"
step "a file over WebDAV"
compose exec -T kernoid kernoid account grant-service "$administrator" files >/dev/null
head -c 300000 /dev/urandom >"$work/file.bin"
web -u "$address:$password" -T "$work/file.bin" "$base/webdav/$address/file.bin"
web -u "$address:$password" "$base/webdav/$address/file.bin" | cmp - "$work/file.bin" || fail "the file is another"
echo "$image: OK"
