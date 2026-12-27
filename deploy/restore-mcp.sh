#!/bin/bash
# Roll a clum-mcp deployment back to a snapshot made by backup-mcp.sh.
#
# Runs ON THE SERVER (codex-relay).
#
#   bash restore-mcp.sh <snapshot-dir> --binary-only   # safest: code only
#   bash restore-mcp.sh <snapshot-dir>                 # code + config + database
#   bash restore-mcp.sh <snapshot-dir> --dry-run       # show what would change
#
# --binary-only is the right choice for a bad build: it keeps every audit
# event, API key, bridge enrollment and role binding created since the
# snapshot. A full restore additionally rolls the database back, DISCARDING
# everything written after the snapshot — it asks for confirmation and takes
# its own safety snapshot first, so the restore itself is reversible.
#
# Recordings and releases are never touched by either mode.
set -euo pipefail

SNAP="${1:-}"
MODE="full"
case "${2:-}" in
    --binary-only) MODE="binary" ;;
    --dry-run)     MODE="dry" ;;
    "")            ;;
    *) echo "unknown option: $2" >&2; exit 2 ;;
esac

BIN="${BIN:-/usr/local/bin/clum-mcp}"
CONF_DIR="${CONF_DIR:-/etc/clum}"
DATA_DIR="${DATA_DIR:-/root/.clum}"
UNIT="${UNIT:-clum-mcp}"
UNIT_FILE="/etc/systemd/system/${UNIT}.service"
BACKUP_ROOT="${BACKUP_ROOT:-/root/clum-backups}"
# Bridges reconnect with a 0.5–30s full-jitter backoff; give them that long
# plus margin before declaring the restore unhealthy.
SETTLE_SECS="${SETTLE_SECS:-45}"

log()  { printf '>>> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "must run as root"
[ -n "$SNAP" ] || die "usage: $0 <snapshot-dir> [--binary-only|--dry-run]"
[ -d "$SNAP" ] || die "no such snapshot: $SNAP"
[ -x "$SNAP/clum-mcp" ] || die "snapshot has no binary: $SNAP/clum-mcp"

log "snapshot: $SNAP"
[ -f "$SNAP/baseline.txt" ] && grep -E '^(stamp|version|agent_rows|bridge_rows)=' "$SNAP/baseline.txt"

# ── 1. Verify the snapshot before trusting it ──────────────────────────────
if [ -f "$SNAP/SHA256SUMS" ]; then
    ( cd "$SNAP" && sha256sum -c --quiet SHA256SUMS ) || die "snapshot checksum mismatch — refusing to restore"
    log "snapshot checksums OK"
fi
CURRENT_SHA=$(sha256sum "$BIN" | awk '{print $1}')
SNAP_SHA=$(sha256sum "$SNAP/clum-mcp" | awk '{print $1}')
log "current binary: ${CURRENT_SHA:0:16}  ->  snapshot: ${SNAP_SHA:0:16}"
[ "$CURRENT_SHA" = "$SNAP_SHA" ] && log "note: binary already matches the snapshot"

if [ "$MODE" = "dry" ]; then
    echo
    echo "Would replace:"
    echo "  $BIN  <-  $SNAP/clum-mcp"
    echo "  $CONF_DIR/*  <-  $SNAP/etc-clum/*"
    [ -f "$SNAP/clum-mcp.service" ] && echo "  $UNIT_FILE  <-  $SNAP/clum-mcp.service"
    echo "Would restart: $UNIT (all bridge connections drop and reconnect)"
    echo "Would NOT touch: $DATA_DIR/audit.db, recordings/, releases/"
    echo
    echo "A full (non --binary-only) restore would ALSO roll back:"
    echo "  $DATA_DIR/audit.db  <-  $SNAP/audit.db"
    echo "  discarding audit events, keys, enrollments and bindings written since the snapshot"
    exit 0
fi

if [ "$MODE" = "full" ]; then
    [ -f "$SNAP/audit.db" ] || die "snapshot has no audit.db — use --binary-only"
    echo
    warn "FULL restore rolls the database back to $(basename "$SNAP")."
    warn "Audit events, API keys, bridge enrollments and role bindings created"
    warn "since that snapshot will be LOST. A safety snapshot is taken first."
    printf 'Type RESTORE to proceed: '
    read -r reply
    [ "$reply" = "RESTORE" ] || die "aborted"
fi

# ── 2. Safety snapshot of the CURRENT state (makes this restore reversible) ─
SAFETY="$BACKUP_ROOT/pre-restore-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$SAFETY"; chmod 700 "$SAFETY"
cp -a "$BIN" "$SAFETY/clum-mcp"
cp -a "$CONF_DIR" "$SAFETY/etc-clum"
[ -f "$UNIT_FILE" ] && cp -a "$UNIT_FILE" "$SAFETY/clum-mcp.service"
systemctl is-active "$UNIT" > "$SAFETY/unit_active_before" 2>/dev/null || true
log "safety snapshot of current state: $SAFETY"

# ── 3. Stop ────────────────────────────────────────────────────────────────
WAS_ACTIVE=0
systemctl is-active --quiet "$UNIT" && WAS_ACTIVE=1
if [ "$WAS_ACTIVE" = 1 ]; then
    log "stopping $UNIT"
    systemctl stop "$UNIT"
fi
# If anything below fails, put the service back rather than leaving it down.
# Both binary AND config are rolled forward: a half-applied config with the
# old binary could itself be what prevents startup.
restore_on_error() {
    warn "restore failed — rolling forward to the safety snapshot"
    install -m 755 "$SAFETY/clum-mcp" "${BIN}.undo" 2>/dev/null && \
        mv -f "${BIN}.undo" "$BIN" 2>/dev/null || true
    [ -d "$SAFETY/etc-clum" ] && cp -a "$SAFETY/etc-clum/." "$CONF_DIR/" 2>/dev/null || true
    [ -f "$SAFETY/clum-mcp.service" ] && \
        install -m 644 "$SAFETY/clum-mcp.service" "$UNIT_FILE" 2>/dev/null && \
        systemctl daemon-reload 2>/dev/null || true
    rm -f "${BIN}.restoring" 2>/dev/null || true
    systemctl start "$UNIT" 2>/dev/null || true
    warn "service restart attempted; safety snapshot: $SAFETY"
}
trap restore_on_error ERR

# ── 4. Binary (install to a temp name, then atomic rename) ─────────────────
# A running executable cannot be overwritten in place on Linux (ETXTBSY);
# the service is already stopped, but rename is still the safe primitive.
install -m 755 "$SNAP/clum-mcp" "${BIN}.restoring"
"$BIN.restoring" --version >/dev/null 2>&1 || die "snapshot binary does not execute on this host"
mv -f "${BIN}.restoring" "$BIN"
log "binary restored: $("$BIN" --version 2>&1 | head -1)"

# ── 5. Config, certs, unit ─────────────────────────────────────────────────
if [ -d "$SNAP/etc-clum" ]; then
    cp -a "$SNAP/etc-clum/." "$CONF_DIR/"
    chmod 600 "$CONF_DIR/server.key" 2>/dev/null || true
    chmod 644 "$CONF_DIR/ca.crt" "$CONF_DIR/server.crt" 2>/dev/null || true
    log "config + certs restored"
fi
if [ -f "$SNAP/clum-mcp.service" ]; then
    install -m 644 "$SNAP/clum-mcp.service" "$UNIT_FILE"
    systemctl daemon-reload
    log "systemd unit restored"
fi

# ── 6. Database (full mode only) ───────────────────────────────────────────
if [ "$MODE" = "full" ]; then
    # Move the live DB aside instead of deleting it: the -wal/-shm siblings
    # belong to the OLD main file and must not be paired with the restored one.
    for suffix in "" "-wal" "-shm"; do
        [ -f "$DATA_DIR/audit.db$suffix" ] && \
            mv -f "$DATA_DIR/audit.db$suffix" "$SAFETY/audit.db$suffix"
    done
    install -m 600 "$SNAP/audit.db" "$DATA_DIR/audit.db"
    log "database rolled back (previous DB kept in $SAFETY)"
fi
if [ -d "$SNAP/recording-keys" ]; then
    cp -a "$SNAP/recording-keys/." "$DATA_DIR/recording-keys/"
    log "recording keys restored"
fi

# ── 7. Start ───────────────────────────────────────────────────────────────
trap - ERR
log "starting $UNIT"
systemctl start "$UNIT"
sleep 3
systemctl is-active --quiet "$UNIT" || {
    journalctl -u "$UNIT" -n 30 --no-pager || true
    die "$UNIT failed to start — see the log above; safety snapshot: $SAFETY"
}

# ── 8. Health checks ───────────────────────────────────────────────────────
log "health checks"
FAIL=0

ss -ltn 2>/dev/null | grep -q ':9788' \
    && log "  port 9788 listening" || { warn "  port 9788 NOT listening"; FAIL=1; }

# 401 proves the HTTP surface answers and auth is enforced. A connection
# failure or 5xx would mean the process is up but not serving.
CODE=$(curl -sk --max-time 10 --noproxy '*' -o /dev/null -w '%{http_code}' \
    -X POST "https://127.0.0.1:9788/mcp" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"restore-probe","version":"1"}}}' || echo 000)
[ "$CODE" = 401 ] || [ "$CODE" = 200 ] \
    && log "  /mcp answers (HTTP $CODE)" || { warn "  /mcp returned HTTP $CODE"; FAIL=1; }

"$BIN" audit verify --db "$DATA_DIR/audit.db" > "$SAFETY/chain-after.txt" 2>&1 \
    && log "  audit chain OK ($(grep -m1 'Hashed events' "$SAFETY/chain-after.txt"))" \
    || { warn "  audit chain BROKEN — see $SAFETY/chain-after.txt"; FAIL=1; }

AGENTS=$("$BIN" agent list 2>/dev/null | tail -n +2 | grep -c . || true)
BRIDGES=$("$BIN" bridge list 2>/dev/null | tail -n +2 | grep -c . || true)
log "  api keys: $AGENTS   enrolled bridges: $BRIDGES"
if [ -f "$SNAP/baseline.txt" ]; then
    EXP_A=$(grep '^agent_rows=' "$SNAP/baseline.txt" | cut -d= -f2)
    EXP_B=$(grep '^bridge_rows=' "$SNAP/baseline.txt" | cut -d= -f2)
    [ "$AGENTS" = "$EXP_A" ] || warn "  api key count $AGENTS != snapshot $EXP_A"
    [ "$BRIDGES" = "$EXP_B" ] || warn "  bridge count $BRIDGES != snapshot $EXP_B"
fi

# Bridges are the real continuity signal: they reconnect on their own.
log "waiting up to ${SETTLE_SECS}s for bridges to reconnect"
for _ in $(seq 1 "$SETTLE_SECS"); do
    ONLINE=$(ss -tn 2>/dev/null | grep -c ':9788' || true)
    [ "$ONLINE" -ge 1 ] && break
    sleep 1
done
log "  established connections on 9788: ${ONLINE:-0}"

echo
if [ "$FAIL" = 0 ]; then
    log "RESTORE COMPLETE"
else
    warn "RESTORE COMPLETED WITH WARNINGS — review the checks above"
fi
echo "Safety snapshot (undo this restore): $SAFETY"
echo "Verify from a client:  host_list should return the enrolled hosts again."
[ "$FAIL" = 0 ] || exit 1