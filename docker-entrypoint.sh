#!/bin/sh
set -eu

# Persistent volume mounts are commonly root-owned. Make configured data
# directories writable by appuser, then run the web process unprivileged.
for directory in "${DATA_DIR:-/data}" "${UPLOADS_DIR:-/data/uploads}" "${QR_DIR:-/data/qr_codes}" "${FACES_DIR:-/data/faces}" "${BACKUP_DIR:-/data/backups}"; do
    mkdir -p "$directory"
    chown -R appuser:appuser "$directory"
done

exec gosu appuser "$@"
