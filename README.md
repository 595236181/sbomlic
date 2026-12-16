# sbomlic

Validate the SPDX licence declarations inside your SBOM.

`sbomlic` reads CycloneDX JSON, SPDX JSON, SPDX tag-value and SPDX 3.0 JSON-LD
documents, finds every place a licence is declared, and checks it against the
SPDX License List. It answers the question a
SBOM review actually asks: *are these licence fields real, current, and
internally consistent?*

It is a linter, not an SBOM generator or a schema validator.

```console
$ sbomlic check bom.json
bom.json  cyclonedx 1.6
  error    components[1].licenses[0].license.id = MITT
           error: unknown SPDX license identifier "MITT"
  error    components[3].licenses[0].license.id = MIT OR Apache-2.0
           error: licence id must be a single SPDX identifier, but "MIT OR Apache-2.0" is a compound expression; use licenses[].expression instead
  warning  components[4].licenses[0].license.id = GPL-2.0
           warning: license identifier "GPL-2.0" is deprecated on the SPDX License List
  13 declarations: 8 clean, 0 info, 1 warning, 4 error
```

## Why this exists

SBOM tools are excellent at *producing* documents and poor at *scrutinising* the
licence fields inside them. A CycloneDX file passes structural validation while
containing `MITT`, a compound expression stuffed into a field that only accepts a
single identifier, an SPDX `GPL-2.0` that has been deprecated for a decade, or a
`LicenseRef-Proprietary` that no part of the document ever defines. Each of those
silently breaks downstream licence analysis.

sbomlic checks one narrow thing and does it offline: it embeds the SPDX License
List, so CI needs no network call to spdx.org and no licence to a third-party
service.

## Install

```console
go install github.com/595236181/sbomlic/cmd/sbomlic@latest
```

Or grab a binary from the [releases page](https://github.com/595236181/sbomlic/releases).

Building from source requires Go 1.22 or newer. The module has no third-party
dependencies.

## Usage

### Check SBOM documents

Give it files or directories. Directories are searched for `*.json`, `*.jsonld`
and `*.spdx`, skipping `.git`, `node_modules`, `vendor`, `dist`, `build` and
`target`.

```console
$ sbomlic check ./sboms
$ sbomlic check --quiet --strict ./dist/bom.json   # only problems, warnings fail
$ sbomlic check --json ./sboms | jq .documents     # machine-readable
```

Tag-value documents report by section and tag rather than JSON path:

```console
$ sbomlic check --quiet testdata/spdx-2.3.spdx
testdata/spdx-2.3.spdx  spdx SPDX-2.3
  error    packages[2].PackageLicenseConcluded = MITT
           error: unknown SPDX license identifier "MITT"
  error    packages[4].PackageLicenseConcluded = LicenseRef-NeverDeclared
           error: LicenseRef-NeverDeclared is used in the expression but not declared in a LicenseID tag in an ExtractedText section
  17 declarations: 12 clean, 0 info, 1 warning, 4 error
```

SPDX 3.0 JSON-LD locates findings by graph element, and checks both the simple
expression form and the expanded set form:

```console
$ sbomlic check --quiet testdata/spdx-3.0.1.jsonld
testdata/spdx-3.0.1.jsonld  spdx SPDX-3.0.1
  error    @graph[5].simplelicensing_licenseExpression = MITT OR Apache-2.0
           error: unknown SPDX license identifier "MITT"
  error    @graph[15].expandedlicensing_subjectAddition = MIT
           error: unknown SPDX exception identifier "MIT"
  warning  @graph[13].expandedlicensing_member[1] = https://example.org/doc#nowhere
           warning: licence reference "https://example.org/doc#nowhere" does not resolve to any element in @graph
  15 declarations: 8 clean, 0 info, 3 warning, 4 error
```

The second line is the point of that case: SPDX 3 writes licences and licence
additions as the same `spdx.org/licenses` URI shape, so `subjectAddition` is
checked against the Exceptions List rather than the licence list. Using `MIT`
where an addition belongs is an error, and a real addition such as
`Classpath-exception-2.0` passes.

### Validate a single expression

```console
$ sbomlic validate "MIT OR Apache-2.0" "GPL-2.0"
ok       MIT OR Apache-2.0
warning  GPL-2.0: license identifier "GPL-2.0" is deprecated on the SPDX License List
```

### Inspect how an expression parses

```console
$ sbomlic parse "(MIT OR Apache-2.0) AND GPL-2.0-only"
input:     (MIT OR Apache-2.0) AND GPL-2.0-only
rendered:  (MIT OR Apache-2.0) AND GPL-2.0-only
canonical: (Apache-2.0 OR MIT) AND GPL-2.0-only
licenses:  MIT, Apache-2.0, GPL-2.0-only
refs:      (none)
exceptions: (none)
tree:
AND
├─ OR
│  ├─ MIT
│  └─ Apache-2.0
└─ GPL-2.0-only
```

`canonical` is the form `sbomlic.Equal` compares: same-operator chains flattened,
duplicate operands removed, operands sorted. Two expressions that permit the same
licences always share a canonical form, which makes them usable as map keys.

### Report the embedded list

```console
$ sbomlic list
SPDX License List 3.29.0
  licenses:   740
  exceptions: 86
  specials:   NOASSERTION, NONE
```

## What gets reported

| Severity | Condition |
| --- | --- |
| error | Identifier is not on the SPDX License List |
| error | Expression has invalid SPDX syntax |
| error | `licenses[].license.id` holds a compound expression instead of one identifier |
| error | SPDX document uses a `LicenseRef-…` it never declares in `hasExtractedLicensingInfos` |
| error | `WITH` names something absent from the SPDX Exceptions List |
| warning | Identifier is deprecated by SPDX |
| warning | Trailing `+`, retired by SPDX 2.1 in favour of `-or-later` |
| warning | `NONE` or `NOASSERTION` combined with other licences |
| info | `license.id` is `OTHER` with no companion name |
| info | `license.ref` points at an external document sbomlic does not fetch |

The grammar follows the [SPDX licence expression
specification](https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/):
`WITH` binds tighter than `AND`, which binds tighter than `OR`, and the three
keywords are case-sensitive. `mit or Apache-2.0` is therefore an error, not a
case-insensitive spelling of a valid expression.

## Exit status

| Code | Meaning |
| --- | --- |
| 0 | Everything passed |
| 1 | At least one error, or a warning with `--strict` |
| 2 | Bad usage, unreadable input, or a document sbomlic could not identify |

## Using it as a library

```go
import (
	"github.com/595236181/sbomlic/sbom"
	"github.com/595236181/sbomlic/spdx"
)

report, err := sbom.ScanFile("bom.json", spdx.MustEmbedded())
if err != nil {
	return err
}
for _, f := range report.Findings {
	if f.WorstSeverity() == spdx.SeverityError {
		fmt.Printf("%s: %s = %s\n", f.Path, f.Value, f.Issues)
	}
}
```

The `spdx` package stands alone if you only need expression handling:

```go
node, err := spdx.Parse("MIT OR Apache-2.0")
canonical := spdx.Normalize(node)
issues := spdx.Validate(node, spdx.MustEmbedded())
same := spdx.Equal(node, spdx.MustParse("Apache-2.0 OR MIT"))
```

### Tracking a newer licence list

The embedded list is a snapshot. To check against a different release without
rebuilding, point at the upstream files:

```console
$ sbomlic check -licenses licenses.json -exceptions exceptions.json ./sboms
```

Only one of the two may be supplied; the other falls back to the embedded copy.

## Scope and known gaps

Stated plainly, because a linter that hides its blind spots is worse than no
linter:

- **XML CycloneDX is not supported**, only JSON.
- **SPDX 3.0 expanded licences are checked by identifier, not by structure.** The
  `expandedlicensing_*` model has no expression string, so sbomlic validates the
  licences and additions it references rather than reconstructing an expression
  the document never contained.
- **Tag-value sections are tracked positionally.** A `PackageLicenseConcluded` is
  attributed to the nearest preceding `PackageName`, as the specification orders
  each section. A hand-written file that puts licence tags before their
  `PackageName` will attribute them to the document rather than to a package.
- **Schema validation is out of scope.** sbomlic matches on field names rather
  than validating against the CycloneDX or SPDX schemas; use a dedicated
  validator for structural correctness.
- **`license.ref` targets are not fetched**, so a reference that resolves to an
  invalid expression is invisible here.
- **Licence compatibility analysis is not implemented.** sbomlic checks that
  expressions are *well formed*; it does not conclude whether two components may
  be combined.

## How the embedded list is produced

`spdx/data/list.json` is generated from the upstream SPDX data by
[`cmd/genlist`](cmd/genlist), which reduces the full files to identifiers and
flags. Regenerate it with:

```console
make update-list
```

The generated file is committed, so builds and tests never touch the network.

## Related tools

Several projects parse SPDX expressions or generate SBOMs. sbomlic is
deliberately smaller than all of them: no dependencies, no network at run time,
and one job — auditing the licence fields that generation tools leave behind. If
you need CycloneDX XML or SBOM generation, this is not that tool.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Start with `make check`, which runs
gofmt, vet and the test suite.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).

SPDX identifier data is redistributed from the [SPDX License
List](https://spdx.org/licenses/) under its own terms; `spdx/data/list.json`
carries the list version it was generated from.
