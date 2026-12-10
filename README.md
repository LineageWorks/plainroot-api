# Plainroot API

`plainroot-api` is the workspace root for Plainroot's reusable libraries. It
owns their submodule pins, build order, development scripts, and staged library
installation. Desktop services and consumer applications live in their own
roots.

Clone the API workspace and its component repositories with:

```sh
git clone --recurse-submodules https://github.com/LineageWorks/plainroot-api.git
cd plainroot-api
```

The shared `plainroot-scripts` checkout is expected beside this root. Set
`PLAINROOT_SCRIPTS_ROOT` to use a different checkout.

## Workspace projects

The API workspace builds:

- `plainroot-core`, `plainroot-config`, `plainroot-i18n`, and `plainroot-state`
  for common lifecycle, configuration, localization, and state contracts.
- `plainroot-audio` and `plainroot-audio-visualizer` for capture and
  renderer-neutral visualization data.
- `plainroot-image`, `plainroot-render`, `plainroot-graph`, and
  `plainroot-canvas-lua` for renderer-independent content and scene APIs.
- `plainroot-gfx-vulkan` and `plainroot-wayland` for backend integrations.
- `plainroot-settings-client`, `plainroot-system-info`, and
  `plainroot-storage` for typed service and host-facing APIs.
- `plainroot-validation`, `plainroot-ui`, `plainroot-ui-mdviewer`, and
  `plainroot-toolkit` for validation and application UI composition.

`third_party/md4c` is pinned here because `plainroot-ui-mdviewer` consumes it.

[plainroot-auth](plainroot-auth/README.md) provides provider profile references
and credential lifecycle through the desktop Secret Service. Auth releases
independently, and this workspace pins its reviewed commit at `plainroot-auth/`.
After updating an existing API checkout to the submodule layout, initialize
Auth with `git submodule update --init -- plainroot-auth`.

## Build and test

Install development files for Lua 5.5 or Lua 5.4. Meson checks versioned
Lua 5.5 pkg-config packages first and also accepts a supported `lua.pc`.
After switching Lua versions, rebuild the API and Desktop workspaces together
so the embedded runtimes and native Validation module use the same Lua ABI.
Keep shared configuration and view scripts compatible with Lua 5.4.

```sh
just build
just build-tests
just test
just test-project plainroot-ui "UI layout containers"
just --set locale ru run-showcase
just run-graph-demo
just run-todos
just run-lua-todos
just designer-todos tasks
just designer-lua-todos tasks
just --set locale de run-audio-visualizer-test
just stage
```

Meson build trees live in `build/`. `PLAINROOT_REBUILD=0` reuses a configured
tree when running `build-if-needed` through another Plainroot root. Set
`PLAINROOT_BUILD_ROOT`, `PLAINROOT_BUILD_TYPE`, `PLAINROOT_BUILD_JOBS`,
`PLAINROOT_PREFIX`, or `PLAINROOT_STAGE_ROOT` to override local defaults.
The API test suite also builds and tests the validation/state integration consumer
against the workspace libraries. Toolkit uses GIO (`libgio-2.0`) for XDG portal
requests and dispatches completions on the GLib event context.

Workspace dependencies resolve through sibling Meson `meson-uninstalled`
packages; the build does not require installing these libraries on the host.

Use `just update` to advance this root's component submodules and `just status`
to review their pins. Commit reviewed component changes in their owning
repositories before committing updated root pins.

Each library keeps its own public API and version. The submodule repositories
remain independently buildable and versioned outside this aggregate root.

## License

The workspace scripts, build files, and accompanying workspace documentation are
licensed under the [MIT License](LICENSE). Each component retains its own license.
For example, [plainroot-auth](plainroot-auth/LICENSE) uses the GNU LGPL.
