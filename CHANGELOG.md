# Changelog

All notable changes to sbomlic are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

What counts as a breaking change deserves a sharper line than usual for a
command-line tool:

- A new error or warning emitted for input that previously passed is a **minor**
  release, because it can fail an existing CI job.
- A change to exit codes, flag names, JSON output keys or the Go API is
  **major**.
- Adding a check that only reports on input sbomlic previously could not read at
  all is **patch**.

## [Unreleased]

### Added

- SPDX tag-value (`.spdx`) documents are read. `sbomlic check` now collects
  `*.spdx` as well as `*.json` when walking a directory.
- The tokenizer follows the SPDX reference reader in `spdx/tools-golang`:
  `#` comment lines, blank lines, CRLF / LF / lone-CR endings, splitting only on
  the first colon, and `<text>…</text>` blocks that may span lines. A `#` inside
  a text block stays literal, and an unclosed block is an error.
- Findings in tag-value documents are located by section and tag
  (`packages[2].PackageLicenseConcluded`) since the format has no JSON path, and
  the undeclared-reference advice names `LicenseID` rather than
  `hasExtractedLicensingInfos` when reading `.spdx`.
- `sbomlic version` now reports the version recorded by `go install module@version`,
  not just the `-ldflags` stamp, so installed binaries no longer all claim to be
  "dev".

### Fixed

- `go install github.com/595236181/sbomlic/cmd/sbomlic@v0.1.0` produced a binary
  that reported `sbomlic dev`.

## [0.1.0] - 2026-12-17

### Added

- `sbomlic parse`, `validate`, `check`, `list` and `version` commands.
- `spdx` package: an SPDX licence expression parser with a documented AST,
  canonicalisation via `Normalize`, equivalence via `Equal`, and identifier
  validation via `Validate`.
- `sbom` package: licence-field extraction for CycloneDX JSON and SPDX JSON,
  including cross-checking `LicenseRef-…` uses against
  `hasExtractedLicensingInfos`.
- `spdx/data/list.json`: SPDX License List 3.29.0, 740 licence identifiers and 86
  exception identifiers, embedded so checks run offline.
- `cmd/genlist`: regenerates the embedded list from upstream SPDX data.
- `NewResolver` accepts upstream `licenses.json` and `exceptions.json` so a
  deployment can track a newer list than the one compiled in.

### Known gaps

- SPDX tag-value, SPDX 3.0 JSON-LD and CycloneDX XML are not read.
- No licence compatibility analysis; sbomlic validates expressions, it does not
  reason about combining them.

[Unreleased]: https://github.com/595236181/sbomlic/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/595236181/sbomlic/releases/tag/v0.1.0
