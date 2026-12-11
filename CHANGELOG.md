# Changelog

## Unreleased

- Keep obsolete announcements from replaying when accessibility is re-enabled.

- Pin the UI fix that keeps keyboard focus visible after scroll reflow.

- Add changelog baselines for eleven shared libraries and document the API versions they track.

- Pin Vulkan bitmap-strike rendering and Toolkit emoji font fallback.

- Expose custom function plots with a chart accessibility role.

- Expose clipped character bounds for editable text and refresh AT-SPI after caret movement.

- Expose F1 through F12 and Insert to focused widget input.

- Expose direct AT-SPI text editing for supported text fields and areas using their normal edit path.

- Pin Vulkan layer invalidation so concurrent updates preserve correct compositing.

- Pin UI focus restoration and drag cancellation across responsive layouts.

- Pin UI support for visible rich-text character bounds through AT-SPI.

- Pin explicit accessibility actions and localized AT-SPI labels in UI and Toolkit.

- Pin UI and Toolkit support for custom viewport text geometry and AT-SPI range queries.

- Send the active sortable table header to screen readers through AT-SPI.
- Keep sortable table headers visible during keyboard navigation and
  accessibility actions.
- Resolve stylesheet margins once per widget measurement or placement.

- Pin Auth from its independent repository at the existing `plainroot-auth/`
  path.

## 0.1.0

- Apply wallpaper audio brightness to solid-color Vulkan render passes.
- Establish the first versioned API aggregate for independently versioned
  libraries and their staged Meson SDK.
- Toolkit restores the invoking control's focus when returning from a
  portal file chooser.
- UI list options preserve a distinct keyboard outline as focus moves away
  from the selected option.
- UI 0.50.0 reports text-area selection changes so applications can keep
  their document state in sync with keyboard and accessibility input.
- UI 0.51.0 and Toolkit 0.32.1 expose read-only terminal viewport text and
  caret position through AT-SPI.
- Shared plain-text and Markdown file previews follow each paragraph's
  direction, including inside Arabic and Hebrew interfaces.
- Keep the requested end of horizontal UI scroll areas visible on resize
  while preserving manual scrolling.
- Core 0.12.0 and Config 0.3.0 add bounded directory-scoped reads and Lua
  includes, with existing C exports and library SONAMEs preserved.
- Toolkit Lua 0.11.0 validates and creates views through a retained bundle
  directory. Graph Lua 0.2.0 uses the same directory for graph specifications.
- UI 0.49.0 and Toolkit Lua 0.12.0 support wrapping text that updates through
  a Lua string binding.
- Toolkit now limits frame retries for hidden or otherwise unavailable Wayland
  outputs. This preserves rendering on other outputs and resumes promptly when
  the compositor reports progress.
- Toolkit keeps key repeats in the same modal, window, or application scope
  as the original shortcut press.
- UI dropdowns reserve room for the selected label even when keyboard focus
  draws an outline.
- Toolkit File Preview provides a shared GTK bookmarks reader.
- Wayland output snapshots report compositor logical geometry when available.
- Toolkit ships an optional Shortcut Config companion for transactional Lua
  shortcut reloads.
- Verified Vulkan surface recovery through resize, remap, and compositor loss
  on headless Labwc using the staged renderer.
- Settings Client 0.2.0 adds revision-aware Appearance transactions while
  preserving the v1 image-path calls.
- Toolkit delivers focus changes to screen readers when a modal opens or
  closes. Verified in the staged Editor with Orca and an external AT-SPI client.
- UI publishes caret and selection changes after vertical text navigation,
  including paging on the staged Editor's Labwc session.
- The native C++ and Lua Todo examples and the headless fixture share the same
  task rules. Lua views retain search focus and selection across list refresh.
