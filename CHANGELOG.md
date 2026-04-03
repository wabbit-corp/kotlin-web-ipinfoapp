# Changelog

## Unreleased

- Move `BlackboxApi` onto shared `Etiquette`, `Timeouts`, retry, and body-sampling helpers from `kotlin-web-common` while keeping the existing public API shape.
- Fix stale-while-error handling for V1 and V2 fetch failures by preserving transport and parse failures until the cache fallback decision is made.
- Add regression coverage for V1 stale fallback in addition to the existing V2 and happy-path tests.
