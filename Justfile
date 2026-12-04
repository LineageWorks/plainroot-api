set shell := ["bash", "-euo", "pipefail", "-c"]

locale := ""
app_locale := if locale == "" { "en" } else { locale }
visualizer_locale := if locale == "" { "system" } else { locale }
shared_scripts := env_var_or_default("PLAINROOT_SCRIPTS_ROOT", "../plainroot-scripts")

[group("help")]
default:
    @just --list

[group("build")]
build:
    ./scripts/workspace.sh build

[group("tests")]
build-tests:
    PLAINROOT_BUILD_TESTS=true ./scripts/workspace.sh build

[group("tests")]
test:
    ./scripts/workspace.sh test

[group("tests")]
[positional-arguments]
test-list *args:
    @./scripts/run-workspace-meson-tests.sh --list "$@"

[group("tests")]
[positional-arguments]
test-project project *tests:
    @./scripts/run-workspace-meson-tests.sh "$@"

[group("staged")]
stage:
    ./scripts/workspace.sh stage

[group("apps")]
[positional-arguments]
run-audio-visualizer-test *args:
    ./scripts/workspace.sh build-if-needed
    ./scripts/workspace.sh build-audio-visualizer-test
    ./scripts/run-workspace.sh --locale {{quote(visualizer_locale)}} "plainroot-audio-visualizer-test/po" plainroot-audio-visualizer-test/plainroot-audio-visualizer-test --debug "$@"

# Run the toolkit showcase from a terminal inside a Desktop debug session.
[group("apps")]
[positional-arguments]
run-showcase *args:
    ./scripts/workspace.sh build-if-needed
    ./scripts/run-workspace.sh --locale {{quote(app_locale)}} "plainroot-toolkit/po" plainroot-toolkit/plainroot-toolkit-showcase "$@"

[group("apps")]
[positional-arguments]
run-graph-demo *args:
    ./scripts/workspace.sh build-if-needed
    ./scripts/run-workspace.sh plainroot-toolkit/plainroot-toolkit-graph-demo "$@"

[group("apps")]
[positional-arguments]
run-todos *args:
    ./scripts/workspace.sh build-if-needed
    ./scripts/run-workspace.sh --locale {{quote(app_locale)}} "plainroot-toolkit/examples/todos/po" plainroot-toolkit/examples/todos/plainroot-toolkit-todos "$@"

[group("apps")]
[positional-arguments]
run-lua-todos *args:
    ./scripts/workspace.sh build-if-needed
    ./scripts/run-workspace.sh --locale {{quote(app_locale)}} "plainroot-toolkit/examples/lua_todos/po" plainroot-toolkit/examples/lua_todos/plainroot-toolkit-lua-todos "$@"

[group("apps")]
designer-todos view="tasks":
    ./scripts/open-todo-in-designer.sh todos "{{view}}"

[group("apps")]
designer-lua-todos view="tasks":
    ./scripts/open-todo-in-designer.sh lua-todos "{{view}}"

[group("repos")]
update:
    git submodule update --remote --merge

[group("repos")]
status:
    {{quote(shared_scripts / "bin/workspace-repos")}} . status

[group("repos")]
push:
    {{quote(shared_scripts / "bin/workspace-repos")}} . push
