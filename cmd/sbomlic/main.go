// Command sbomlic checks the licence declarations in SBOM documents.
//
// Usage:
//
//	sbomlic parse   <expression>              show the parse tree
//	sbomlic validate <expression>...          check identifiers against SPDX
//	sbomlic check    <file-or-dir>...         check licence fields in SBOMs
//	sbomlic list                              report the embedded SPDX list
//	sbomlic version
//
// Exit status is 0 when everything passes, 1 when a check fails, and 2 for a
// usage or I/O error.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/595236181/sbomlic/sbom"
	"github.com/595236181/sbomlic/spdx"
)

// version is the build-time stamp from -ldflags. It stays "dev" for plain
// go build and go install, which do not pass ldflags.
var version = "dev"

// reportVersion returns the version to print.
//
// go install module@v1.2.3 records the resolved version in the binary's build
// info without needing ldflags, so preferring the stamp and falling back to that
// makes both the release archives and a plain go install report the truth.
func reportVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return version
}

const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

// stream groups the two writers a command reports through, so that tests can
// capture output without replacing process globals.
type stream struct {
	out io.Writer
	err io.Writer
}

func main() {
	os.Exit(run(stream{os.Stdout, os.Stderr}, os.Args[1:]))
}

func run(s stream, args []string) int {
	if len(args) == 0 {
		usage(s.err)
		return exitUsage
	}
	switch args[0] {
	case "parse":
		return cmdParse(s, args[1:])
	case "validate":
		return cmdValidate(s, args[1:])
	case "check":
		return cmdCheck(s, args[1:])
	case "list":
		return cmdList(s)
	case "version", "--version", "-V":
		fmt.Fprintln(s.out, "sbomlic", reportVersion())
		return exitOK
	case "help", "--help", "-h":
		usage(s.out)
		return exitOK
	default:
		fmt.Fprintf(s.err, "sbomlic: unknown command %q\n\n", args[0])
		usage(s.err)
		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `sbomlic checks SPDX licence expressions inside SBOM documents.

Usage:
  sbomlic parse    <expression>      show how an expression parses
  sbomlic validate <expression>...   check identifiers against the SPDX lists
  sbomlic check    <path>...         check licence fields in SBOM files
  sbomlic list                       report the embedded SPDX license list
  sbomlic version                    print the version

Paths given to check may be files or directories; directories are searched for
*.json and *.spdx. Run "sbomlic <command> -h" for the flags each command accepts.
`)
}

// options holds the flags shared by every subcommand.
type options struct {
	licensesFile   string
	exceptionsFile string
	strict         bool
	quiet          bool
	jsonOut        bool
}

func (o *options) register(fs *flag.FlagSet) {
	fs.StringVar(&o.licensesFile, "licenses", "",
		"override the SPDX license list from a licenses.json file")
	fs.StringVar(&o.exceptionsFile, "exceptions", "",
		"override the SPDX exception list from an exceptions.json file")
	fs.BoolVar(&o.strict, "strict", false, "treat deprecation warnings as failures")
	fs.BoolVar(&o.quiet, "quiet", false, "report only declarations with problems")
	fs.BoolVar(&o.jsonOut, "json", false, "emit machine-readable JSON")
}

// resolver builds the identifier set the command should check against.
func (o *options) resolver() (spdx.Resolver, error) {
	if o.licensesFile == "" && o.exceptionsFile == "" {
		return spdx.MustEmbedded(), nil
	}
	lic, err := readMaybe(o.licensesFile)
	if err != nil {
		return nil, err
	}
	exc, err := readMaybe(o.exceptionsFile)
	if err != nil {
		return nil, err
	}
	return spdx.NewResolver(lic, exc)
}

// readMaybe loads a path, returning nil for an empty path.
func readMaybe(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

// verdict maps a severity onto a process exit code.
func (o *options) verdict(sev spdx.Severity) int {
	switch sev {
	case spdx.SeverityError:
		return exitFail
	case spdx.SeverityWarning:
		if o.strict {
			return exitFail
		}
		return exitOK
	default:
		return exitOK
	}
}

func cmdParse(s stream, args []string) int {
	fs := flag.NewFlagSet("parse", flag.ContinueOnError)
	fs.SetOutput(s.err)
	var o options
	o.register(fs)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(s.err, "sbomlic parse: exactly one expression is required")
		return exitUsage
	}
	expr := fs.Arg(0)

	n, err := spdx.Parse(expr)
	if err != nil {
		fmt.Fprintln(s.err, err)
		return exitFail
	}
	fmt.Fprintf(s.out, "input:      %s\n", expr)
	fmt.Fprintf(s.out, "rendered:   %s\n", n)
	fmt.Fprintf(s.out, "canonical:  %s\n", spdx.Normalize(n))
	fmt.Fprintf(s.out, "licenses:   %s\n", joinOr(none, spdx.LicenseIDs(n)...))
	fmt.Fprintf(s.out, "refs:       %s\n", joinOr(none, spdx.RefIDs(n)...))
	fmt.Fprintf(s.out, "exceptions: %s\n", joinOr(none, spdx.ExceptionIDs(n)...))
	fmt.Fprint(s.out, "tree:\n")
	fmt.Fprint(s.out, tree(n))
	return exitOK
}

func cmdValidate(s stream, args []string) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(s.err)
	var o options
	o.register(fs)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(s.err, "sbomlic validate: at least one expression is required")
		return exitUsage
	}
	res, err := o.resolver()
	if err != nil {
		fmt.Fprintln(s.err, "sbomlic:", err)
		return exitUsage
	}

	worst := spdx.SeverityInfo
	for _, expr := range fs.Args() {
		n, err := spdx.Parse(expr)
		if err != nil {
			fmt.Fprintf(s.out, "%-8s %v\n", "error", err)
			worst = spdx.SeverityError
			continue
		}
		issues := spdx.Validate(n, res)
		if len(issues) == 0 {
			if !o.quiet {
				fmt.Fprintf(s.out, "%-8s %s\n", "ok", expr)
			}
			continue
		}
		if s := spdx.WorstSeverity(issues); s > worst {
			worst = s
		}
		for _, is := range issues {
			fmt.Fprintf(s.out, "%-8s %s: %s\n", is.Severity, expr, is.Message)
		}
	}
	return o.verdict(worst)
}

func cmdCheck(s stream, args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(s.err)
	var o options
	o.register(fs)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(s.err, "sbomlic check: at least one file or directory is required")
		return exitUsage
	}
	res, err := o.resolver()
	if err != nil {
		fmt.Fprintln(s.err, "sbomlic:", err)
		return exitUsage
	}

	files, err := expand(fs.Args())
	if err != nil {
		fmt.Fprintln(s.err, "sbomlic:", err)
		return exitUsage
	}
	if len(files) == 0 {
		fmt.Fprintln(s.err, "sbomlic check: no SBOM documents found in the given paths")
		return exitUsage
	}

	if o.jsonOut {
		return checkJSON(s, files, res, &o)
	}
	return checkText(s, files, res, &o)
}

func checkText(s stream, files []string, res spdx.Resolver, o *options) int {
	worst := spdx.SeverityInfo
	for _, path := range files {
		rep, err := sbom.ScanFile(path, res)
		if err != nil {
			fmt.Fprintf(s.err, "%s: %v\n", path, err)
			worst = spdx.SeverityError
			continue
		}
		fmt.Fprintf(s.out, "%s  %s %s\n", path, rep.Format, rep.SpecVersion)
		for _, f := range rep.Findings {
			if len(f.Issues) == 0 {
				if !o.quiet {
					fmt.Fprintf(s.out, "  ok       %s = %s\n", f.Path, f.Value)
				}
				continue
			}
			fmt.Fprintf(s.out, "  %-8s %s = %s\n", f.WorstSeverity(), f.Path, f.Value)
			for _, is := range f.Issues {
				fmt.Fprintf(s.out, "           %s: %s\n", is.Severity, is.Message)
			}
		}
		c := rep.Counts()
		fmt.Fprintf(s.out, "  %d declarations: %d clean, %d info, %d warning, %d error\n",
			c.Total(), c.Clean, c.Info, c.Warning, c.Error)
		if sv := rep.WorstSeverity(); sv > worst {
			worst = sv
		}
	}
	return o.verdict(worst)
}

func checkJSON(s stream, files []string, res spdx.Resolver, o *options) int {
	type docResult struct {
		Path   string       `json:"path"`
		Report *sbom.Report `json:"report,omitempty"`
		Error  string       `json:"error,omitempty"`
	}
	var out struct {
		LicenseList string      `json:"licenseList"`
		Documents   []docResult `json:"documents"`
	}
	out.LicenseList = spdx.EmbeddedVersion()
	worst := spdx.SeverityInfo

	for _, path := range files {
		dr := docResult{Path: filepath.ToSlash(path)}
		rep, err := sbom.ScanFile(path, res)
		if err != nil {
			dr.Error = err.Error()
			worst = spdx.SeverityError
		} else {
			dr.Report = rep
			if sv := rep.WorstSeverity(); sv > worst {
				worst = sv
			}
		}
		out.Documents = append(out.Documents, dr)
	}

	enc := json.NewEncoder(s.out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(s.err, "sbomlic:", err)
		return exitUsage
	}
	return o.verdict(worst)
}

func cmdList(s stream) int {
	r, err := spdx.Embedded()
	if err != nil {
		fmt.Fprintln(s.err, "sbomlic:", err)
		return exitFail
	}
	licenses, exceptions, listVersion := spdx.Stats(r)
	fmt.Fprintf(s.out, "SPDX License List %s\n", listVersion)
	fmt.Fprintf(s.out, "  licenses:   %d\n", licenses)
	fmt.Fprintf(s.out, "  exceptions: %d\n", exceptions)
	fmt.Fprintf(s.out, "  specials:   %s, %s\n", spdx.NoAssertion, spdx.None)
	return exitOK
}

// skippedDirs are directory names that are almost never the code under review
// and often hold large numbers of unrelated JSON files.
var skippedDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"dist":         true,
	"build":        true,
	"target":       true,
}

// scanExtensions are the extensions collected when a directory is walked. Both
// JSON dialects share .json, SPDX 3 JSON-LD uses .jsonld, and SPDX tag-value
// uses .spdx.
var scanExtensions = map[string]bool{".json": true, ".jsonld": true, ".spdx": true}

// expand turns a list of files and directories into the documents to check.
// An explicit file argument is kept whatever its extension, so that a SBOM named
// without a conventional suffix can still be checked.
func expand(args []string) ([]string, error) {
	var out []string
	for _, root := range args {
		info, err := os.Stat(root)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", root, err)
		}
		if !info.IsDir() {
			out = append(out, root)
			continue
		}
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if skippedDirs[d.Name()] && path != root {
					return fs.SkipDir
				}
				return nil
			}
			if scanExtensions[strings.ToLower(filepath.Ext(path))] {
				out = append(out, path)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk %s: %w", root, err)
		}
	}
	return out, nil
}

const none = "(none)"

func joinOr(fallback string, items ...string) string {
	if len(items) == 0 {
		return fallback
	}
	return strings.Join(items, ", ")
}

// tree renders the parse tree with box-drawing connectors.
func tree(n spdx.Node) string {
	var b strings.Builder
	writeTree(&b, n, "", "")
	return b.String()
}

// writeTree prints one node. linePrefix is the text that precedes the node's own
// label, and childPrefix is what its children inherit, so that a completed
// branch stops drawing vertical bars below it.
func writeTree(b *strings.Builder, n spdx.Node, linePrefix, childPrefix string) {
	b.WriteString(linePrefix + nodeLabel(n) + "\n")
	children := n.Children()
	for i, c := range children {
		conn, extend := "├─ ", "│  "
		if i == len(children)-1 {
			conn, extend = "└─ ", "   "
		}
		writeTree(b, c, childPrefix+conn, childPrefix+extend)
	}
}

func nodeLabel(n spdx.Node) string {
	switch v := n.(type) {
	case *spdx.Op:
		return v.Op.String()
	case *spdx.With:
		return "WITH " + v.Exception
	case *spdx.License:
		return v.String()
	case *spdx.Ref:
		return v.String()
	default:
		return fmt.Sprint(n)
	}
}
