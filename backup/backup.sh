#!/usr/bin/env bash
set -euo pipefail

: "${BACKUP_DIR:=/backups}"
: "${RETENTION_DAYS:=5}"

ts="$(date -u +%Y%m%dT%H%M%SZ)"
file="${BACKUP_DIR}/pgdump_${ts}.sql.gz"

mkdir -p "${BACKUP_DIR}"

echo "[backup] Creating ${file}"
pg_dump -Fc "${PGDATABASE}" | gzip > "${file}"

echo "[backup] Deleting backups older than ${RETENTION_DAYS} days"
find "${BACKUP_DIR}" -type f -name "pgdump_*.sql.gz" -mtime +"${RETENTION_DAYS}" -delete

echo "[backup] Done"
