# Contributing

Thanks for taking the time. sbomlic is small on purpose, and keeping it that way
is part of the work.

## Before you start

If you want a change that adds a dependency, a network call at run time, or a new
output format, open an issue first. Those are the three things most likely to be
declined, and it is cheaper to agree on that up front than after you have written
the code.

## Setting up

You need Go 1.22 or newer. Nothing else — there are no third-party modules.

```console
git clone https://github.com/595236181/sbomlic
cd sbomlic
make check
```

`make check` runs gofmt, `go vet` and the test suite. It is the same thing CI
runs, so a green run locally means a green run on the pull request.

Other targets:

| Target | Purpose |
| --- | --- |
| `make build` | Build `sbomlic` and `genlist` into `build/` |
| `make test` | `go test ./...` |
| `make cover` | Write `coverage.out` and print per-package coverage |
| `make fmt` | Rewrite files with gofmt |
| `make update-list` | Regenerate the embedded SPDX list from upstream |

## Where things live

```
spdx/        expression grammar: lexer, parser, AST, normalisation, validation
sbom/        document traversal: format detection, CycloneDX and SPDX rules
cmd/sbomlic/ the CLI
cmd/genlist/ regenerates spdx/data/list.json
testdata/    SBOM fixtures shared by the tests
```

Two rules keep the layering honest:

- **`spdx` must not import `sbom`.** Grammar handling has no business knowing
  about document shapes, and keeping the dependency one-directional is what lets
  people use the parser on its own.
- **Everything in `spdx/` and `sbom/` is public API.** Anything that should not
  be is unexported rather than moved to `internal/`, so that both packages stay
  usable as libraries.

## Adding a check

Checks belong next to the thing they examine.

A new expression-level rule goes in `spdx/validate.go`. Return an `Issue` with
the right `Severity`, and add the case to `TestValidate` in the same commit.
Reserve `SeverityError` for things a strict SPDX consumer must reject; if the
expression still parses and is merely discouraged, it is a warning.

A new document-level rule goes in the relevant visitor in `sbom/`, with a fixture
under `testdata/`. Extend an existing fixture rather than adding a near-duplicate
file, and keep every deliberately-broken value reachable from a test by its JSON
path.

## Updating the SPDX licence list

`spdx/data/list.json` is generated, so never edit it by hand:

```console
make update-list SPDX_LIST_VERSION=3.30.0
```

The commit should contain the new file and nothing else, which is what makes a
list refresh reviewable as a diff of identifiers. `TestEmbeddedList` fails if the
file is malformed or empty.

## Testing conventions

- Table-driven tests with a `name` per case, so a failure names itself.
- Error tests assert the *kind* of failure, not just that something failed.
- `TestRoundTrip` and `TestNormalizeIsIdempotent` guard algebraic properties. If
  you change rendering or normalisation, they are the tests to watch.
- `sbom` tests index findings by JSON path instead of asserting on ordering, so
  that unrelated traversal changes do not break them.

Run the race detector before sending a change that touches the lazy licence-list
load:

```console
go test -race ./...
```

## Pull requests

- One check or one fix per pull request.
- A pull request that changes behaviour updates `CHANGELOG.md` under
  `Unreleased`.
- Write the commit message for someone reading `git log` in a year: say why, not
  just what.
- If you add a command-line flag, document it in `README.md` and in the
  command's own `-h` output.

## Style

Standard Go, enforced by gofmt and vet. A few specifics this codebase follows:

- Errors are lowercase, unpunctuated, and carry the package prefix only where it
  helps: `spdx: unknown license identifier ...`.
- Validation never returns a single error. It returns every `Issue`, because a
  person fixing a SBOM wants the whole list, not the first failure.
- Exported identifiers are documented with sentences that state the contract,
  including what happens at the edges.

## Licence

By contributing, you confirm that your contribution is available under the
Apache License 2.0 and that you have the right to offer it that way.
