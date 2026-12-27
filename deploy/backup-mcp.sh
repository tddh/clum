#!/bin/bash
# Snapshot everything needed to roll a clum-mcp deployment back.
#
# Runs ON THE SERVER (codex-relay). Idempotent: each run makes a new snapshot.
#
#   bash backup-mcp.sh              # hot snapshot (service keeps running)
#   bash backup-mcp.sh --quiesce    # stop service, snapshot, start it again
#
# --quiesce gives a byte-exact audit.db (WAL checkpointed by a clean stop) at
# the cost of a few seconds of downtime. The hot path uses SQLite's online
# backup API instead, which is consistent but may lag the newest commits.
#
# Recordings and releases are NOT copied: they are large, append-only, and
# nothing in an upgrade rewrites them. Their file counts are recorded so a
# restore can prove they were left alone.
set -euo pipefail

BACKUP_ROOT="${BACKUP_ROOT:-/root/clum-backups}"
BIN="${BIN:-/usr/local/bin/clum-mcp}"
CONF_DIR="${CONF_DIR:-/etc/clum}"
DATA_DIR="${DATA_DIR:-/root/.clum}"
UNIT="${UNIT:-clum-mcp}"
UNIT_FILE="/etc/systemd/system/${UNIT}.service"
QUIESCE=0
[ "${1:-}" = "--quiesce" ] && QUIESCE=1

STAMP=$(date +%Y%m%d-%H%M%S)
DEST="$BACKUP_ROOT/$STAMP"

log() { printf '>>> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "must run as root"
command -v python3 >/dev/null || die "python3 is required for the SQLite backup"
[ -x "$BIN" ] || die "binary not found: $BIN"

mkdir -p "$DEST"
chmod 700 "$BACKUP_ROOT" "$DEST"

log "snapshot -> $DEST (quiesce=$QUIESCE)"

# ── 1. Baseline: what "healthy" looked like before the upgrade ──────────────
# Captured FIRST, while the old binary is still the one answering. A restore
# compares against these numbers, so they must describe the pre-change state.
{
    echo "stamp=$STAMP"
    echo "version=$("$BIN" --version 2>&1 | head -1)"
    echo "binary_sha256=$(sha256sum "$BIN" | awk '{print $1}')"
    echo "unit_active=$(systemctl is-active "$UNIT" 2>/dev/null || true)"
    echo "unit_enabled=$(systemctl is-enabled "$UNIT" 2>/dev/null || true)"
    echo "agent_rows=$("$BIN" agent list 2>/dev/null | tail -n +2 | grep -c . || true)"
    echo "bridge_rows=$("$BIN" bridge list 2>/dev/null | tail -n +2 | grep -c . || true)"
    echo "recordings_files=$(find "$DATA_DIR/recordings" -type f 2>/dev/null | wc -l)"
    echo "releases_files=$(find "$DATA_DIR/releases" -type f 2>/dev/null | wc -l)"
    echo "listening=$(ss -ltn 2>/dev/null | grep -c ':9788' || true)"
} > "$DEST/baseline.txt"
"$BIN" audit verify --db "$DATA_DIR/audit.db" > "$DEST/chain-before.txt" 2>&1 || \
    log "WARNING: audit chain already broken before backup — see chain-before.txt"
grep -E '^(version|agent_rows|bridge_rows)=' "$DEST/baseline.txt"

# ── 2. Stop the service if a byte-exact database was requested ──────────────
WAS_ACTIVE=0
if [ "$QUIESCE" = 1 ]; then
    systemctl is-active --quiet "$UNIT" && WAS_ACTIVE=1
    if [ "$WAS_ACTIVE" = 1 ]; then
        log "stopping $UNIT for a quiescent snapshot"
        systemctl stop "$UNIT"
        # Always bring it back, even if a later step fails.
        trap '[ "$WAS_ACTIVE" = 1 ] && systemctl start "$UNIT" || true' EXIT
    fi
fi

# ── 3. Binary, config, certs, unit ─────────────────────────────────────────
cp -a "$BIN" "$DEST/clum-mcp"
cp -a "$CONF_DIR" "$DEST/etc-clum"
[ -f "$UNIT_FILE" ] && cp -a "$UNIT_FILE" "$DEST/clum-mcp.service"
# hosts.yaml is server-authoritative; bridges enroll into the runtime DB, so
# the DB copy below is what actually carries the enrolled host set.
for f in hosts.yaml server-config.yaml token bridge.env; do
    [ -f "$DATA_DIR/$f" ] && cp -a "$DATA_DIR/$f" "$DEST/data-$f"
done
cp -a "$DATA_DIR/recording-keys" "$DEST/recording-keys" 2>/dev/null || true
log "binary + config + certs + unit + recording keys copied"

# ── 4. Database ────────────────────────────────────────────────────────────
# Never `cp` a live WAL database: the -wal/-shm siblings must match the main
# file byte-for-byte or the copy is corrupt. The online backup API produces a
# single self-contained file that is always consistent.
if [ "$QUIESCE" = 1 ] && [ "$WAS_ACTIVE" = 1 ]; then
    cp -a "$DATA_DIR/audit.db" "$DEST/audit.db"
    log "audit.db copied cold (byte-exact)"
else
    python3 - "$DATA_DIR/audit.db" "$DEST/audit.db" <<'PY'
import sqlite3, sys
src, dst = sys.argv[1], sys.argv[2]
# mode=ro so a stray write can never touch production.
s = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
d = sqlite3.connect(dst)
with d:
    s.backup(d)
print(f"audit.db online backup: {d.execute('select count(*) from audit_events').fetchone()[0]} events")
s.close(); d.close()
PY
fi
chmod 600 "$DEST/audit.db"

# ── 5. Prove the snapshot is restorable ────────────────────────────────────
"$BIN" audit verify --db "$DEST/audit.db" > "$DEST/chain-snapshot.txt" 2>&1 || {
    cat "$DEST/chain-snapshot.txt"
    die "snapshot database failed chain verification — do not rely on it"
}
grep -E '^(Chain check|Hashed events)' "$DEST/chain-snapshot.txt"

# ── 6. Manifest + one-command restore hint ─────────────────────────────────
# Exclude the manifest itself: the redirect creates it before `find` walks the
# tree, so a self-entry would hash a partially written file and never verify.
( cd "$DEST" && find . -type f ! -name SHA256SUMS -printf '%P\n' | sort | xargs sha256sum ) \
    > "$DEST/SHA256SUMS"
cat > "$DEST/RESTORE.txt" <<EOF
Snapshot: $DEST
Taken:    $STAMP (quiesce=$QUIESCE)
Version:  $(grep '^version=' "$DEST/baseline.txt" | cut -d= -f2-)

Restore everything (binary + config + database):
    bash /root/restore-mcp.sh $DEST

Restore only the binary (keeps all data written since this snapshot):
    bash /root/restore-mcp.sh $DEST --binary-only

Inspect without changing anything:
    bash /root/restore-mcp.sh $DEST --dry-run
EOF

log "done: $DEST"
du -sh "$DEST"
echo
cat "$DEST/RESTORE.txt"