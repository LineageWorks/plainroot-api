#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$ROOT_DIR/scripts/workspace-paths.sh"
BUILD_ROOT="$(workspace_build_root "$ROOT_DIR")"
locale_args=()
if [[ "${1:-}" == --locale && $# -ge 4 ]]; then
  locale_dir=$3
  [[ -z "$locale_dir" ]] || locale_dir="$BUILD_ROOT/$locale_dir"
  scripts_root=${PLAINROOT_SCRIPTS_ROOT:-$ROOT_DIR/../plainroot-scripts}
  [[ "$scripts_root" == /* ]] || scripts_root="$ROOT_DIR/$scripts_root"
  locale_args=("$scripts_root/bin/run-localized" "$2" "$locale_dir")
  shift 3
fi
if (($# == 0)); then
  printf 'Usage: %s [--locale LOCALE LOCALE_DIR] BUILD_RELATIVE_PROGRAM [ARG ...]\n' "${0##*/}" >&2
  exit 2
fi
program="$BUILD_ROOT/$1"
shift
if [[ ! -f "$program" || ! -x "$program" ]]; then
  printf 'error: API build executable is missing: %s\nRun just build first.\n' "$program" >&2
  exit 1
fi
use_workspace_libraries "$BUILD_ROOT"
exec "${locale_args[@]}" "$program" "$@"
