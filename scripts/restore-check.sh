#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Restores a backup taken before people were erased and a tenant was deleted, with this checkout's kernoid, and checks
# that they go again (KPR 0020, 4.4) – and that who is brought back on purpose (`kernoid privacy bring-back`) stays:
#
# 1. an installation with calendars, in it a tenant with Alice, Bob, Carol, and another tenant;
# 2. the backup: pg_dump;
# 3. Alice and Carol are erased, the other tenant is deleted, by the worker of the running kernoid;
# 4. the backup is restored into an empty database. The list of who was erased is kept, as object storage would be: here
#    it is a row of `blob_objects` (`[blob] kind = "database"`), saved before and put back;
# 5. Carol is taken off the list; `kernoid migrate`, `kernoid serve`: Alice and the other tenant go again, Bob and Carol
#    have their calendars;
# 6. the backup counts as one of another PostgreSQL cluster, which had made far more transactions: a webhook still gets
#    what was not sent to it yet when the backup was taken, and what happens after the restore, nothing twice.
#
#   scripts/restore-check.sh [BINARY]
#
# BINARY defaults to target/debug/kernoid (`cargo build --bin kernoid`). DATABASE_URL, curl, psql or PSQL, pg_dump or
# PG_DUMP as for scripts/profile-check.sh.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
binary=$(cd "$root" && realpath "${1:-target/debug/kernoid}")
admin=${DATABASE_URL:?"DATABASE_URL: a PostgreSQL role that may create databases"}
port=${PORT:-18382}
host=restore.localhost
name="kernoid_restore_$$"
base="http://127.0.0.1:$port"
work=$(mktemp -d)
password=$(openssl rand -hex 16)
server=""

stop() {
    [ -z "$server" ] && return 0
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
    server=""
}
cleanup() {
    stop
    sql "DROP DATABASE IF EXISTS $name WITH (FORCE)" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
step() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAILED: %s\n' "$*" >&2; [ -f "$work/server.log" ] && tail -n 30 "$work/server.log" >&2; exit 1; }
sql() {
    if [ -n "${PSQL:-}" ]; then $PSQL -qc "$1"; else psql "$admin" -qc "$1"; fi
}
# psql in the installation's database, reading statements from stdin.
sql_in() {
    if [ -n "${PSQL:-}" ]; then $PSQL -qAt -v ON_ERROR_STOP=1 -d "$name"; else psql "${admin%/*}/$name" -qAt -v ON_ERROR_STOP=1; fi
}
dump() {
    if [ -n "${PG_DUMP:-}" ]; then $PG_DUMP -d "$name" "$@"; else pg_dump "${admin%/*}/$name" "$@"; fi
}
kernoid() { "$binary" --config "$work/config.toml" "$@"; }
last() { kernoid "$@" | tail -n 1; }
serve() {
    "$binary" --config "$work/config.toml" serve >"$work/server.log" 2>&1 &
    server=$!
    for _ in $(seq 1 60); do
        curl -fsS "$base/readyz" >/dev/null 2>&1 && return 0
        sleep 1
    done
    fail "kernoid did not get ready"
}
# Whether a command answers what is expected within two minutes.
until_true() {
    for _ in $(seq 1 120); do
        "$@" && return 0
        sleep 1
    done
    return 1
}
open_requests() { [ -z "$(kernoid privacy requests "$tenant" --open)" ]; }
other_is_gone() { ! kernoid tenant list "$instance" | grep -q "$other"; }

cat >"$work/config.toml" <<TOML
roles = ["api", "worker"]

[services]
mail = false
files = false

[http]
listen = "127.0.0.1:$port"
public_scheme = "http"
public_port = $port

[database]
url = "${admin%/*}/$name"
migrate_url = "${admin%/*}/$name"

[blob]
kind = "database"

[encryption]
main_key = "$(openssl rand -hex 32)"
TOML

step "an installation"
sql "CREATE DATABASE $name" >/dev/null
kernoid migrate >/dev/null
instance=$(last instance add --name Restore --domain "$host")
tenant=$(last tenant add "$instance" --name Firma)
other=$(last tenant add "$instance" --name Other)
for domain in firma.test other.test; do
    of=$tenant
    [ "$domain" = other.test ] && of=$other
    last tenant add-domain "$of" "$domain" >/dev/null
    last tenant verify-domain "$of" "$domain" --trust >/dev/null
done
declare -a ids
for person in alice@firma.test bob@firma.test carol@firma.test dora@other.test; do
    of=$tenant
    [ "$person" = dora@other.test ] && of=$other
    id=$(last account add "$of" "$person" --name "${person%@*}")
    kernoid account grant-service "$id" calendars >/dev/null
    printf '%s\n' "$password" | kernoid account password "$id" >/dev/null
    ids+=("$id")
done
alice=${ids[0]} bob=${ids[1]} carol=${ids[2]}
kernoid privacy periods "$tenant" --grace 0 >/dev/null
event() {
    printf 'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//kernoid//restore-check//EN\r\nBEGIN:VEVENT\r\nUID:%s\r\nDTSTAMP:20261201T080000Z\r\nDTSTART:20261224T090000Z\r\nDTEND:20261224T100000Z\r\nSUMMARY:Before the backup\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n' "$1"
}
for id in "$alice" "$bob" "$carol"; do
    calendar=$(kernoid collections list "$id" | grep -oE '[0-9a-f]{8}-[0-9a-f-]{27}' | head -n 1)
    event "$id" >"$work/event.ics"
    kernoid collections import "$id" "$calendar" "$work/event.ics" >/dev/null
    kernoid collections export "$id" "$calendar" | grep -q "Before the backup" || fail "no event for $id"
done

# A webhook that has heard of all there is, and one event it has not.
deliveries() { kernoid webhooks deliveries "$webhook" | grep -c "account.changed" || true; }
unread() {
    echo "SELECT count(*) FROM events e, projection_cursors c WHERE c.name = 'webhooks'
          AND (e.transaction_id, e.position) > (c.transaction_id::text::xid8, c.position)" | sql_in
}
all_read() { [ "$(unread)" = 0 ]; }
webhook=$(kernoid webhooks add "$tenant" Check https://hook.invalid/ --event account.changed |
    grep -oE '[0-9a-f]{8}-[0-9a-f-]{27}' | head -n 1)
serve
until_true all_read || fail "the webhooks do not read the events"
stop
kernoid account rename "$bob" Robert >/dev/null
[ "$(unread)" -ge 1 ] || fail "nothing waits for the webhook"

step "the backup"
# The cluster it comes from had counted a thousand million transactions more.
sql_in <<'SQL'
ALTER TABLE events DISABLE TRIGGER events_no_update_or_delete;
UPDATE events SET transaction_id = (transaction_id::text::int8 + 1000000000)::text::xid8;
ALTER TABLE events ENABLE TRIGGER events_no_update_or_delete;
UPDATE projection_cursors SET transaction_id = transaction_id + 1000000000 WHERE transaction_id > 0;
SQL
dump --no-owner --no-privileges >"$work/backup.sql"

step "Alice and Carol are erased, the other tenant is deleted"
for id in "$alice" "$carol"; do
    kernoid privacy request "$id" erase >/dev/null
done
kernoid tenant deactivate "$other" >/dev/null
kernoid tenant remove "$other" --with-content >/dev/null
serve
until_true open_requests || fail "the erasures are not done"
[ "$(kernoid privacy erasures "$tenant" | wc -l)" -eq 2 ] || fail "no records of the erasures"
stop

step "the backup is restored, the list is kept"
list="FROM blob_objects WHERE path LIKE '%/erased-subjects.json'"
echo "SELECT count(*) $list" | sql_in | grep -qx 1 || fail "no list of who was erased"
echo "COPY (SELECT path, content, stored_at $list) TO STDOUT" | sql_in >"$work/list"
sql "DROP DATABASE $name WITH (FORCE)" >/dev/null
sql "CREATE DATABASE $name" >/dev/null
sql_in <"$work/backup.sql" >/dev/null
{ echo "COPY blob_objects (path, content, stored_at) FROM STDIN;"; cat "$work/list"; echo '\.'; } | sql_in
kernoid account list "$tenant" | grep -q alice || fail "the backup does not have Alice: nothing is checked"
kernoid tenant list "$instance" | grep -q "$other" || fail "the backup does not have the other tenant"

step "Carol is brought back on purpose, the rest goes again"
kernoid privacy bring-back "$carol"
kernoid migrate
kernoid account list "$tenant" | grep -q alice && fail "Alice is still there"
serve
until_true other_is_gone || fail "the other tenant is still there"
until_true open_requests || fail "the erasures are not done again"
kernoid account rename "$bob" Bob >/dev/null
until_true all_read || fail "the webhooks do not read the events after the restore"
stop
[ "$(deliveries)" = 2 ] || fail "the webhook gets $(deliveries) changes of accounts instead of 2"
for id in "$bob" "$carol"; do
    calendar=$(kernoid collections list "$id" | grep -oE '[0-9a-f]{8}-[0-9a-f-]{27}' | head -n 1)
    kernoid collections export "$id" "$calendar" | grep -q "Before the backup" || fail "$id has lost its calendar"
done
left=$(echo "SELECT count(*) FROM calendar_events WHERE account_id = '$alice'" | sql_in)
[ "$left" = 0 ] || fail "Alice's calendar is still there"
echo
echo "a restored backup erases again, and leaves whom it is told to: OK"
