#!/usr/bin/env bash

workspace_scripts_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
source "$workspace_scripts_dir/shared-scripts.sh"
workspace_meson_lib="$(plainroot_shared_script "${workspace_scripts_dir%/*}" lib/meson.sh)" || return
source "$workspace_meson_lib"

# Build order is local to the API root; consumers and service projects are
# deliberately compiled by their owning roots.
PROJECTS=(
  plainroot-core
  plainroot-net
  plainroot-auth
  plainroot-storage
  plainroot-i18n
  plainroot-config
  plainroot-audio
  plainroot-image
  plainroot-render
  plainroot-canvas-lua
  plainroot-graph
  plainroot-graph-lua
  plainroot-system-info
  plainroot-audio-visualizer
  plainroot-gfx-vulkan
  plainroot-wayland
  plainroot-settings-client
  plainroot-state
  plainroot-validation
  plainroot-ui
  plainroot-ui-mdviewer
  plainroot-toolkit
)

workspace_build_root() {
  local workspace_root=$1
  local build_root=${PLAINROOT_BUILD_ROOT:-$workspace_root/build}
  [[ "$build_root" == /* ]] || build_root="$workspace_root/$build_root"
  realpath -m -- "$build_root"
}

workspace_library_path() {
  local build_root=$1 project
  local -a library_dirs=()
  for project in "${PROJECTS[@]}"; do
    if [[ -f "$build_root/$project/meson-private/coredata.dat" ]]; then
      library_dirs+=("$build_root/$project")
    fi
  done
  local IFS=:
  printf '%s' "${library_dirs[*]}"
}

use_workspace_libraries() {
  local library_path
  library_path="$(workspace_library_path "$1")"
  export LD_LIBRARY_PATH="$library_path"
}

workspace_first_unconfigured_project() {
  plainroot_meson_first_unconfigured_project "$1" "${PROJECTS[@]}"
}
