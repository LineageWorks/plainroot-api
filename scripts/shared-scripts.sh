#!/usr/bin/env bash

# Resolve the shared tooling checkout beside this independent workspace root.
plainroot_shared_script() {
  local project_root=$1 path=$2
  local scripts_root=${PLAINROOT_SCRIPTS_ROOT:-$project_root/../plainroot-scripts}
  [[ "$scripts_root" == /* ]] || scripts_root="$project_root/$scripts_root"
  if [[ ! -r "$scripts_root/$path" ]]; then
    printf 'error: shared script %s is missing under %s\n' "$path" "$scripts_root" >&2
    printf 'Check out plainroot-scripts beside this root or set PLAINROOT_SCRIPTS_ROOT.\n' >&2
    return 1
  fi
  printf '%s/%s\n' "$scripts_root" "$path"
}
