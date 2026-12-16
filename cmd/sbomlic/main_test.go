package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/595236181/sbomlic/spdx"
)

// invoke runs the CLI with captured output.
func invoke(args ...string) (code int, out, err string) {
	var o, e bytes.Buffer
	code = run(stream{&o, &e}, args)
	return code, o.String(), e.String()
}

func testdataPath(name string) string {
	return filepath.Join("..", "..", "testdata", name)
}

func TestTree(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "leaf",
			in:   "MIT",
			want: "MIT\n",
		},
		{
			name: "group under and",
			in:   "(MIT OR Apache-2.0) AND GPL-2.0-only",
			want: "AND\n" +
				"├─ OR\n" +
				"│  ├─ MIT\n" +
				"│  └─ Apache-2.0\n" +
				"└─ GPL-2.0-only\n",
		},
		{
			name: "with keeps the licence below the exception",
			in:   "Apache-2.0 WITH LLVM-exception",
			want: "WITH LLVM-exception\n" +
				"└─ Apache-2.0\n",
		},
		{
			name: "right branch stops drawing bars",
			in:   "MIT AND (BSD-3-Clause AND MPL-2.0)",
			want: "AND\n" +
				"├─ MIT\n" +
				"└─ AND\n" +
				"   ├─ BSD-3-Clause\n" +
				"   └─ MPL-2.0\n",
		},
		{
			name: "reference leaf",
			in:   "DocumentRef-sbom:LicenseRef-EULA",
			want: "DocumentRef-sbom:LicenseRef-EULA\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tree(spdx.MustParse(tt.in)); got != tt.want {
				t.Errorf("tree(%q):\n got %q\nwant %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseCommand(t *testing.T) {
	code, out, errOut := invoke("parse", "(MIT OR Apache-2.0) AND GPL-2.0-only")
	if code != exitOK {
		t.Fatalf("exit = %d, want %d (%s)", code, exitOK, errOut)
	}
	for _, want := range []string{
		"input:      (MIT OR Apache-2.0) AND GPL-2.0-only",
		"canonical:  (Apache-2.0 OR MIT) AND GPL-2.0-only",
		"licenses:   MIT, Apache-2.0, GPL-2.0-only",
		"refs:       (none)",
		"exceptions: (none)",
		"├─ OR",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("parse output is missing %q:\n%s", want, out)
		}
	}
}

func TestParseCommandRejectsBadSyntax(t *testing.T) {
	code, _, errOut := invoke("parse", "MIT AND")
	if code != exitFail {
		t.Errorf("exit = %d, want %d", code, exitFail)
	}
	if !strings.Contains(errOut, "spdx:") {
		t.Errorf("error output %q does not carry the spdx prefix", errOut)
	}
}

func TestParseCommandArity(t *testing.T) {
	if code, _, _ := invoke("parse"); code != exitUsage {
		t.Errorf("exit = %d, want %d with no expression", code, exitUsage)
	}
	if code, _, _ := invoke("parse", "MIT", "Apache-2.0"); code != exitUsage {
		t.Errorf("exit = %d, want %d with two expressions", code, exitUsage)
	}
}

func TestValidateCommand(t *testing.T) {
	code, out, _ := invoke("validate", "MIT OR Apache-2.0", "GPL-2.0")
	if code != exitOK {
		t.Errorf("exit = %d, want %d: a warning is not a failure by default\n%s", code, exitOK, out)
	}
	if !strings.Contains(out, "ok       MIT OR Apache-2.0") {
		t.Errorf("output missing the passing case:\n%s", out)
	}
	if !strings.Contains(out, "deprecated") {
		t.Errorf("output missing the deprecation warning:\n%s", out)
	}

	code, out, _ = invoke("validate", "--strict", "GPL-2.0")
	if code != exitFail {
		t.Errorf("--strict exit = %d, want %d\n%s", code, exitFail, out)
	}
}

func TestValidateCommandFailsOnUnknown(t *testing.T) {
	code, out, _ := invoke("validate", "MITT")
	if code != exitFail {
		t.Errorf("exit = %d, want %d\n%s", code, exitFail, out)
	}
	if !strings.Contains(out, `unknown SPDX license identifier "MITT"`) {
		t.Errorf("output missing the unknown identifier message:\n%s", out)
	}
}

func TestValidateCommandQuietHidesPasses(t *testing.T) {
	code, out, _ := invoke("validate", "--quiet", "MIT")
	if code != exitOK {
		t.Fatalf("exit = %d, want %d", code, exitOK)
	}
	if out != "" {
		t.Errorf("--quiet still printed %q", out)
	}
}

func TestValidateCommandNeedsAnArgument(t *testing.T) {
	if code, _, _ := invoke("validate"); code != exitUsage {
		t.Errorf("exit = %d, want %d", code, exitUsage)
	}
}

func TestCheckCommandText(t *testing.T) {
	code, out, _ := invoke("check", testdataPath("cyclonedx-1.6.json"))
	if code != exitFail {
		t.Errorf("exit = %d, want %d for a document with errors\n%s", code, exitFail, out)
	}
	for _, want := range []string{
		"cyclonedx 1.6",
		`unknown SPDX license identifier "MITT"`,
		"compound expression",
		"13 declarations: 6 clean, 2 info, 1 warning, 4 error",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("check output is missing %q:\n%s", want, out)
		}
	}
}

func TestCheckCommandQuietDropsCleanFindings(t *testing.T) {
	code, out, _ := invoke("check", "--quiet", testdataPath("spdx-2.3.json"))
	if code != exitFail {
		t.Fatalf("exit = %d, want %d", code, exitFail)
	}
	if strings.Contains(out, "ok       ") {
		t.Errorf("--quiet still printed clean declarations:\n%s", out)
	}
	if !strings.Contains(out, "MPL-20") {
		t.Errorf("--quiet dropped the declarations that matter:\n%s", out)
	}
}

func TestCheckCommandJSON(t *testing.T) {
	code, out, _ := invoke("check", "--json", testdataPath("spdx-2.3.json"))
	if code != exitFail {
		t.Fatalf("exit = %d, want %d", code, exitFail)
	}

	var payload struct {
		LicenseList string `json:"licenseList"`
		Documents   []struct {
			Path   string `json:"path"`
			Report struct {
				Format      string `json:"format"`
				SpecVersion string `json:"specVersion"`
				Findings    []struct {
					Path   string `json:"path"`
					Kind   string `json:"kind"`
					Value  string `json:"value"`
					Issues []struct {
						Severity string `json:"severity"`
						Message  string `json:"message"`
					} `json:"issues"`
				} `json:"findings"`
			} `json:"report"`
			Error string `json:"error"`
		} `json:"documents"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out)
	}
	if payload.LicenseList != spdx.EmbeddedVersion() {
		t.Errorf("licenseList = %q, want %q", payload.LicenseList, spdx.EmbeddedVersion())
	}
	if len(payload.Documents) != 1 {
		t.Fatalf("documents = %d, want 1", len(payload.Documents))
	}
	doc := payload.Documents[0]
	if doc.Report.Format != "spdx" {
		t.Errorf("format = %q, want spdx", doc.Report.Format)
	}
	if len(doc.Report.Findings) != 15 {
		t.Errorf("findings = %d, want 15", len(doc.Report.Findings))
	}
	// Enumerations must arrive as names, not integers.
	for _, f := range doc.Report.Findings {
		if f.Kind != "expression" {
			t.Errorf("finding %s kind = %q, want expression", f.Path, f.Kind)
		}
		for _, is := range f.Issues {
			if is.Severity != "error" && is.Severity != "warning" && is.Severity != "info" {
				t.Errorf("finding %s severity = %q, want a name", f.Path, is.Severity)
			}
		}
	}
}

func TestCheckCommandReportsUnreadableDocument(t *testing.T) {
	code, out, errOut := invoke("check", testdataPath("not-an-sbom.json"))
	if code != exitFail {
		t.Errorf("exit = %d, want %d\n%s", code, exitFail, out)
	}
	if !strings.Contains(errOut, "unrecognised document") {
		t.Errorf("stderr %q does not explain why the document was rejected", errOut)
	}
}

func TestCheckCommandNeedsAnArgument(t *testing.T) {
	if code, _, _ := invoke("check"); code != exitUsage {
		t.Errorf("exit = %d, want %d", code, exitUsage)
	}
}

func TestCheckCommandMissingFile(t *testing.T) {
	if code, _, errOut := invoke("check", filepath.Join(t.TempDir(), "absent.json")); code != exitUsage {
		t.Errorf("exit = %d, want %d: %s", code, exitUsage, errOut)
	}
}

func TestCheckCommandDirectoryWithNoJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "readme.md"), []byte("# hi"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if code, _, _ := invoke("check", dir); code != exitUsage {
		t.Errorf("exit = %d, want %d when the directory holds nothing to check", code, exitUsage)
	}
}

func TestCheckCommandOverridesLicenseList(t *testing.T) {
	dir := t.TempDir()
	lic := filepath.Join(dir, "licenses.json")
	// A list that knows MITT, so the fixture's usual error disappears.
	if err := os.WriteFile(lic,
		[]byte(`{"licenseListVersion":"0.0.1","licenses":[{"licenseId":"MITT"}]}`), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	code, out, _ := invoke("check", "--licenses", lic, testdataPath("cyclonedx-1.6.json"))
	if code != exitFail {
		t.Fatalf("exit = %d, want %d: other problems remain\n%s", code, exitFail, out)
	}
	if strings.Contains(out, `unknown SPDX license identifier "MITT"`) {
		t.Errorf("MITT was still reported although the override defines it:\n%s", out)
	}
	// MIT is now absent from the list, so it must be reported instead.
	if !strings.Contains(out, `unknown SPDX license identifier "MIT"`) {
		t.Errorf("the override did not replace the embedded list:\n%s", out)
	}
}

func TestCheckCommandMissingLicenseFile(t *testing.T) {
	code, _, errOut := invoke("check", "--licenses", filepath.Join(t.TempDir(), "absent.json"),
		testdataPath("spdx-2.3.json"))
	if code != exitUsage {
		t.Errorf("exit = %d, want %d: %s", code, exitUsage, errOut)
	}
}

func TestListCommand(t *testing.T) {
	code, out, _ := invoke("list")
	if code != exitOK {
		t.Fatalf("exit = %d, want %d", code, exitOK)
	}
	if !strings.Contains(out, spdx.EmbeddedVersion()) {
		t.Errorf("output %q does not name the embedded list version", out)
	}
	if !strings.Contains(out, "licenses:") || !strings.Contains(out, "exceptions:") {
		t.Errorf("output %q is missing the counts", out)
	}
}

func TestReportVersion(t *testing.T) {
	// A plain go build leaves the stamp at its default and records no module
	// version, so the result must never be empty.
	if got := reportVersion(); got == "" {
		t.Error("reportVersion returned an empty string")
	}

	orig := version
	defer func() { version = orig }()

	version = "v9.9.9"
	if got := reportVersion(); got != "v9.9.9" {
		t.Errorf("reportVersion = %q, want the -ldflags stamp to take precedence", got)
	}
}

func TestRunHelpAndVersion(t *testing.T) {
	if code, out, _ := invoke("help"); code != exitOK || !strings.Contains(out, "Usage:") {
		t.Errorf("help: exit = %d, output %q", code, out)
	}
	if code, out, _ := invoke("version"); code != exitOK || !strings.Contains(out, "sbomlic") {
		t.Errorf("version: exit = %d, output %q", code, out)
	}
}

func TestRunUnknownCommand(t *testing.T) {
	if code, _, errOut := invoke("bogus"); code != exitUsage || !strings.Contains(errOut, "unknown command") {
		t.Errorf("run(bogus) = %d, %q", code, errOut)
	}
}

func TestRunNoArgs(t *testing.T) {
	if code, _, errOut := invoke(); code != exitUsage || !strings.Contains(errOut, "Usage:") {
		t.Errorf("run(nil) = %d, %q", code, errOut)
	}
}

func TestJoinOr(t *testing.T) {
	if got := joinOr(none); got != none {
		t.Errorf("joinOr with no items = %q, want %q", got, none)
	}
	if got := joinOr(none, "MIT", "Apache-2.0"); got != "MIT, Apache-2.0" {
		t.Errorf("joinOr = %q, want %q", got, "MIT, Apache-2.0")
	}
}

func TestVerdict(t *testing.T) {
	tests := []struct {
		name   string
		strict bool
		sev    spdx.Severity
		want   int
	}{
		{"clean passes", false, spdx.SeverityInfo, exitOK},
		{"warning passes by default", false, spdx.SeverityWarning, exitOK},
		{"warning fails when strict", true, spdx.SeverityWarning, exitFail},
		{"error always fails", false, spdx.SeverityError, exitFail},
		{"error fails when strict", true, spdx.SeverityError, exitFail},
	}
	for _, tt := range tests {
		o := &options{strict: tt.strict}
		if got := o.verdict(tt.sev); got != tt.want {
			t.Errorf("%s: verdict = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestExpand(t *testing.T) {
	root := t.TempDir()

	// A nested layout that mixes SBOMs, unrelated JSON and a vendored tree.
	for _, rel := range []string{
		"sbom/bom.json",
		"sbom/upper.JSON",
		"sbom/notes.txt",
		"node_modules/left-pad/package.json",
		"vendor/dup.json",
		"config.json",
	} {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	got, err := expand([]string{root})
	if err != nil {
		t.Fatalf("expand: %v", err)
	}

	var names []string
	for _, p := range got {
		rel, err := filepath.Rel(root, p)
		if err != nil {
			t.Fatalf("rel: %v", err)
		}
		names = append(names, filepath.ToSlash(rel))
	}
	sortStrings(names)

	want := []string{"config.json", "sbom/bom.json", "sbom/upper.JSON"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("expand = %v, want %v", names, want)
	}
}

func TestExpandSingleFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bom.spdx.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := expand([]string{path})
	if err != nil {
		t.Fatalf("expand: %v", err)
	}
	if len(got) != 1 || got[0] != path {
		t.Errorf("expand = %v, want the file itself", got)
	}
}

func TestExpandMissingPath(t *testing.T) {
	if _, err := expand([]string{filepath.Join(t.TempDir(), "absent.json")}); err == nil {
		t.Fatal("expand accepted a path that does not exist")
	}
}

func TestReadMaybe(t *testing.T) {
	if data, err := readMaybe(""); err != nil || data != nil {
		t.Errorf("readMaybe(\"\") = %q, %v, want nil, nil", data, err)
	}
	if _, err := readMaybe(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Fatal("readMaybe accepted a path that does not exist")
	}
}

func TestResolverOverrideError(t *testing.T) {
	o := &options{licensesFile: filepath.Join(t.TempDir(), "absent.json")}
	if _, err := o.resolver(); err == nil {
		t.Fatal("resolver accepted a missing licenses file")
	}
}

func TestEmbeddedResolverIsDefault(t *testing.T) {
	o := &options{}
	r, err := o.resolver()
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	if _, ok := r.License("MIT"); !ok {
		t.Error("the default resolver should know MIT")
	}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
