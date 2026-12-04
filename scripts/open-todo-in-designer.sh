#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"

usage() {
  printf 'Usage: %s {todos|lua-todos} {tasks|editor}\n' "${0##*/}" >&2
}

if (($# != 2)); then usage; exit 2; fi

application=$1
view=$2
case "$application:$view" in
  todos:tasks) project="$ROOT_DIR/plainroot-toolkit/examples/todos/designer"; source="tasks.ui.lua" ;;
  todos:editor) project="$ROOT_DIR/plainroot-toolkit/examples/todos/designer"; source="task_editor.ui.lua" ;;
  lua-todos:tasks) project="$ROOT_DIR/plainroot-toolkit/examples/lua_todos/designer"; source="tasks.ui.lua" ;;
  lua-todos:editor) project="$ROOT_DIR/plainroot-toolkit/examples/lua_todos/designer"; source="task_editor.ui.lua" ;;
  *) usage; exit 2 ;;
esac

designer="${PLAINROOT_DESIGNER:-plainroot-designer}"
if [[ "$designer" == */* ]]; then
  [[ -x "$designer" ]] || {
    printf 'error: Designer executable is not executable: %s\n' "$designer" >&2
    exit 127
  }
else
  command -v "$designer" >/dev/null 2>&1 || {
    printf 'error: plainroot-designer is not on PATH; set PLAINROOT_DESIGNER to its executable\n' >&2
    exit 127
  }
fi

[[ -f "$project/$source" ]] || {
  printf 'error: Designer view is missing: %s\n' "$project/$source" >&2
  exit 1
}

cache_root="${XDG_CACHE_HOME:-${HOME:?}/.cache}/plainroot/toolkit/designer-previews"
mkdir -p -- "$cache_root"
source_hash="$(sha256sum "$project/$source" | cut -c 1-16)"
design_directory="$cache_root/$application-$view-$source_hash"

if [[ ! -f "$design_directory/view.json" ]]; then
  if [[ -e "$design_directory" ]]; then
    temporary_root="$(mktemp -d "$cache_root/$application-$view-$source_hash.XXXXXX")"
    design_directory="$temporary_root/design"
  fi
  "$designer" --import-lua "$project" "$source" "$design_directory"
fi

printf 'Designer preview: %s\n' "$design_directory/view.json"
"$designer" "$design_directory/view.json"
