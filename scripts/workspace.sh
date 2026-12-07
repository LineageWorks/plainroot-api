#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$ROOT_DIR/scripts/workspace-paths.sh"
BUILD_ROOT="$(workspace_build_root "$ROOT_DIR")"
STAGE_ROOT="${PLAINROOT_STAGE_ROOT:-$ROOT_DIR/.stage}"
PREFIX="${PLAINROOT_PREFIX:-/usr}"
BUILD_TYPE="${PLAINROOT_BUILD_TYPE:-debugoptimized}"
MD4C_SOURCE_DIR="$ROOT_DIR/third_party/md4c"
BUILD_TESTS="${PLAINROOT_BUILD_TESTS:-false}"

usage() {
  printf 'Usage: %s {build|build-if-needed|build-audio-visualizer-test|test|stage|stage-only}\n' "${0##*/}"
}

if (($# != 1)); then usage >&2; exit 2; fi
ACTION=$1
case "$ACTION" in
  build|build-if-needed|build-audio-visualizer-test|test|stage|stage-only) ;;
  *) usage >&2; exit 2 ;;
esac

PLAINROOT_REBUILD="${PLAINROOT_REBUILD:-1}"
[[ "$PLAINROOT_REBUILD" == 0 || "$PLAINROOT_REBUILD" == 1 ]] || {
  printf 'error: PLAINROOT_REBUILD must be 0 or 1\n' >&2; exit 2;
}
[[ "$BUILD_TESTS" == true || "$BUILD_TESTS" == false ]] || {
  printf 'error: PLAINROOT_BUILD_TESTS must be true or false\n' >&2; exit 2;
}
[[ "$ACTION" != test ]] || BUILD_TESTS=true
[[ "$STAGE_ROOT" == /* ]] || STAGE_ROOT="$ROOT_DIR/$STAGE_ROOT"
for path in "$BUILD_ROOT" "$STAGE_ROOT"; do
  [[ -n "$path" && "$path" != / ]] || {
    printf 'error: refusing unsafe build/stage path: %s\n' "$path" >&2; exit 2;
  }
done

JOBS="${PLAINROOT_BUILD_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf '2')}"
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || {
  printf 'error: PLAINROOT_BUILD_JOBS must be a positive integer\n' >&2; exit 2;
}

LOCAL_PKGCONFIG_PATH=""
for project in "${PROJECTS[@]}"; do
  LOCAL_PKGCONFIG_PATH+="${LOCAL_PKGCONFIG_PATH:+:}$BUILD_ROOT/$project/meson-uninstalled"
done
export PKG_CONFIG_PATH="$LOCAL_PKGCONFIG_PATH"

workspace_dependency_project() {
  case "$1" in
    plainroot-source) printf '%s\n' plainroot-core ;;
    plainroot-toolkit-lua|plainroot-toolkit-graph-view|plainroot-toolkit-shortcut-config) printf '%s\n' plainroot-toolkit ;;
    plainroot-storage-client|plainroot-storage-network-client) printf '%s\n' plainroot-storage ;;
    *) printf '%s\n' "$1" ;;
  esac
}

has_build_tests_option() {
  local options_file=$1/meson.options
  [[ -f "$options_file" ]] || options_file=$1/meson_options.txt
  [[ -f "$options_file" ]] && grep -q "^option('build_tests'," "$options_file"
}

configure_and_build() {
  local project=$1 project_dir="${2:-$ROOT_DIR/$1}" build_dir="$BUILD_ROOT/$1"
  local dependency workspace_project expected_build_dir dependency_info
  local -a dependencies=() meson_args=(--prefix "$PREFIX" --buildtype "$BUILD_TYPE" --pkg-config-path "$LOCAL_PKGCONFIG_PATH")

  [[ -f "$project_dir/meson.build" ]] || {
    printf 'error: missing Meson project: %s\n' "$project_dir" >&2; exit 1;
  }
  mapfile -t dependencies < <(sed -nE "s/.*dependency\\(['\"](plainroot-[[:alnum:]-]+)['\"].*/\\1/p" "$project_dir/meson.build" | sort -u)
  for dependency in "${dependencies[@]}"; do
    workspace_project="$(workspace_dependency_project "$dependency")"
    expected_build_dir="$BUILD_ROOT/$workspace_project/meson-uninstalled/$dependency-uninstalled.pc"
    [[ -f "$expected_build_dir" ]] || {
      printf 'error: %s requires %s from this root, but %s is missing\n' "$project" "$dependency" "$expected_build_dir" >&2
      exit 1
    }
  done
  case "$project" in
    plainroot-ui-mdviewer)
      [[ -f "$MD4C_SOURCE_DIR/CMakeLists.txt" ]] || {
        printf 'error: md4c source is missing: %s\n' "$MD4C_SOURCE_DIR" >&2; exit 1;
      }
      meson_args+=("-Dmd4c_source_dir=$MD4C_SOURCE_DIR") ;;
    plainroot-toolkit) meson_args+=(-Dbuild_showcase=true -Dfile_preview=enabled) ;;
  esac
  if has_build_tests_option "$project_dir"; then meson_args+=("-Dbuild_tests=$BUILD_TESTS"); fi

  printf '\n==> Configure and build %s\n' "$project"
  plainroot_meson_configure "$project_dir" "$build_dir" "${meson_args[@]}"
  meson compile -C "$build_dir" -j "$JOBS"

  if ((${#dependencies[@]})); then
    dependency_info="$(meson introspect --dependencies "$build_dir")"
    for dependency in "${dependencies[@]}"; do
      workspace_project="$(workspace_dependency_project "$dependency")"
      expected_build_dir="$(cd -- "$BUILD_ROOT/$workspace_project" && pwd -P)"
      grep -Fq "$expected_build_dir/" <<<"$dependency_info" || {
        printf 'error: %s did not resolve %s from this root build at %s\n' "$project" "$dependency" "$expected_build_dir" >&2
        exit 1
      }
    done
  fi
}

configure_and_build_audio_visualizer_test() {
  local project_dir="$ROOT_DIR/plainroot-audio-visualizer/examples/audio-visualizer-test"
  local build_dir="$BUILD_ROOT/plainroot-audio-visualizer-test"
  local dependency dependency_info expected_build_dir
  local -a meson_args=(--prefix "$PREFIX" --buildtype "$BUILD_TYPE" --pkg-config-path "$LOCAL_PKGCONFIG_PATH")
  [[ -f "$project_dir/meson.build" ]] || {
    printf 'error: audio visualizer test app is missing: %s\n' "$project_dir" >&2; exit 1;
  }
  for dependency in plainroot-audio plainroot-audio-visualizer plainroot-toolkit plainroot-ui; do
    local package_dir="$BUILD_ROOT/$dependency/meson-uninstalled/$dependency-uninstalled.pc"
    [[ -f "$package_dir" ]] || {
      printf 'error: %s requires %s; missing %s\n' "$project_dir" "$dependency" "$package_dir" >&2; exit 1;
    }
  done
  meson_args+=("-Dbuild_tests=$BUILD_TESTS")
  printf '\n==> Configure and build plainroot-audio-visualizer-test\n'
  plainroot_meson_configure "$project_dir" "$build_dir" "${meson_args[@]}"
  meson compile -C "$build_dir" -j "$JOBS"
  dependency_info="$(meson introspect --dependencies "$build_dir")"
  for dependency in plainroot-audio plainroot-audio-visualizer plainroot-toolkit plainroot-ui; do
    expected_build_dir="$(cd -- "$BUILD_ROOT/$dependency" && pwd -P)"
    grep -Fq "$expected_build_dir/" <<<"$dependency_info" || {
      printf 'error: visualizer example did not resolve %s from %s\n' "$dependency" "$expected_build_dir" >&2; exit 1;
    }
  done
}

build_all() {
  for project in "${PROJECTS[@]}"; do configure_and_build "$project"; done
}

build_tree_exists() {
  local project
  if ! project="$(workspace_first_unconfigured_project "$BUILD_ROOT")"; then
    printf '==> Build tree is incomplete: %s needs Meson setup\n' "$project"
    return 1
  fi
}

prepare_build() {
  if [[ "$PLAINROOT_REBUILD" == 1 ]] || ! build_tree_exists; then
    build_all
  else
    printf '==> Reusing existing API build (PLAINROOT_REBUILD=0)\n'
  fi
}

test_all() {
  prepare_build
  local library_path project status=0
  library_path="$(workspace_library_path "$BUILD_ROOT")"
  for project in "${PROJECTS[@]}"; do
    printf '\n==> Test %s\n' "$project"
    if ! env LD_LIBRARY_PATH="$library_path" meson test --no-rebuild -C "$BUILD_ROOT/$project" --print-errorlogs; then
      status=1
    fi
  done
  local integration=plainroot-validation-state-integration
  configure_and_build "$integration" "$ROOT_DIR/plainroot-validation/examples/state-integration"
  printf '\n==> Test %s\n' "$integration"
  if ! env LD_LIBRARY_PATH="$library_path" meson test --no-rebuild -C "$BUILD_ROOT/$integration" --print-errorlogs; then
    status=1
  fi
  return "$status"
}

stage_all() {
  prepare_build
  mkdir -p -- "$STAGE_ROOT"
  for project in "${PROJECTS[@]}"; do
    printf '\n==> Stage %s under %s\n' "$project" "$STAGE_ROOT"
    meson install -C "$BUILD_ROOT/$project" --no-rebuild --destdir "$STAGE_ROOT"
  done
}

printf 'API root: %s\nBuild tree: %s\nPrefix: %s\nParallel jobs: %s\n' "$ROOT_DIR" "$BUILD_ROOT" "$PREFIX" "$JOBS"
case "$ACTION" in
  build) build_all ;;
  build-if-needed) prepare_build ;;
  build-audio-visualizer-test) configure_and_build_audio_visualizer_test ;;
  test) test_all ;;
  stage) stage_all ;;
  stage-only)
    for project in "${PROJECTS[@]}"; do
      meson install -C "$BUILD_ROOT/$project" --no-rebuild --destdir "$STAGE_ROOT"
    done ;;
esac
