#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export MANTIS_TOR_BIN="$DIR/tor/tor"
exec "$DIR/MANTIS" "$@"
