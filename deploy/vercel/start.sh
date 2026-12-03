#!/usr/bin/env bash
set -euo pipefail
umask 077

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
app_dir="$PWD"
mkdir -p state/feed state/outbox
exec 9>state/server.lock
flock -n 9 || exit 0

export NETRA_HOST_ACCESS_KEY="$(<state/host-key)"
export NETRA_INTEGRATION_TOKEN="$(<state/operator-key)"
export NETRA_FRONTEND_DIR="$app_dir/frontend/dist"
export NETRA_SERVING_BUNDLE_DIR="$app_dir/data/processed/netraids-serving-v1"
export NETRA_MODEL_LIFECYCLE_STATE="$app_dir/state/lifecycle-v1.json"
export NETRA_SERVING_STATE="$app_dir/state/serving-v1.json"
export NETRA_FLOW_FEED_DIR="$app_dir/state/feed"
export NETRA_SIEM_OUTBOX_DIR="$app_dir/state/outbox"
export NETRA_RESULTS_DIR="/tmp/netraids-results"
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1

exec .venv/bin/python -m uvicorn deploy.vercel.sandbox_app:app \
  --host 0.0.0.0 --port 8000 --workers 1 --no-access-log \
  >>state/server.log 2>&1
