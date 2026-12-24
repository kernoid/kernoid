#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Runs the tests of the S3 client against real object storage: the kit's (kit/blob) and the server's on it
# (crates/kernoid-store), which are ignored otherwise. The storage is Garage as deploy/compose runs it.
#
#   scripts/s3-check.sh
#
# Needs Docker with Compose, openssl and, for the tenants' keys, PostgreSQL at DATABASE_URL (a role that may create
# databases). Publishes Garage on 127.0.0.1:$S3_PORT (13900 unless set), and leaves nothing behind.
set -euo pipefail

: "${DATABASE_URL:?set DATABASE_URL to a PostgreSQL that may be used for tests}"
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
port=${S3_PORT:-13900}

compose() {
    docker compose -p kernoid-s3-check --project-directory "$work" --env-file "$work/.env" -f "$work/compose.yaml" \
        -f "$work/ports.yaml" "$@"
}
cleanup() {
    status=$?
    if [ "$status" != 0 ]; then compose logs --tail 50 >&2 || true; fi
    compose down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

cp -R "$root/deploy/compose/." "$work/"
printf 'services:\n  s3:\n    ports: !override ["127.0.0.1:%s:3900"]\n' "$port" >"$work/ports.yaml"
key=GK$(openssl rand -hex 12)
secret=$(openssl rand -hex 32)
{
    # Compose wants every variable of the file, also for the services that do not start here.
    for name in POSTGRES_PASSWORD KERNOID_OWNER_PASSWORD KERNOID_APP_PASSWORD; do echo "$name=$(openssl rand -hex 24)"; done
    for name in KERNOID_MAIN_KEY GARAGE_RPC_SECRET; do echo "$name=$(openssl rand -hex 32)"; done
    echo "S3_ACCESS_KEY_ID=$key"
    echo "S3_SECRET_KEY=$secret"
} >"$work/.env"
compose up -d --wait s3

cd "$root/kit"
KERNOID_TEST_S3="http://127.0.0.1:$port" KERNOID_TEST_S3_REGION=garage KERNOID_TEST_S3_BUCKET=kernoid \
    KERNOID_TEST_S3_KEY=$key KERNOID_TEST_S3_SECRET=$secret \
    KERNOID_TEST_S3_PUBLIC_PATH="http://localhost:$port" \
    cargo test --locked -p kernoid-blob --features s3 --lib -- --ignored against_real_object_storage
cd "$root"
KERNOID__BLOB__ENDPOINT="http://127.0.0.1:$port" KERNOID__BLOB__REGION=garage KERNOID__BLOB__BUCKET=kernoid \
    KERNOID__BLOB__ACCESS_KEY_ID=$key KERNOID__BLOB__SECRET_ACCESS_KEY=$secret \
    cargo test --locked -p kernoid-store --test s3 -- --ignored
