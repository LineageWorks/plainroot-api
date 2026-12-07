# Changelog

## Unreleased

- Toolkit now limits frame retries for hidden or otherwise unavailable Wayland
  outputs. This preserves rendering on other outputs and resumes promptly when
  the compositor reports progress.
- Toolkit keeps key repeats in the same modal, window, or application scope
  as the original shortcut press.
