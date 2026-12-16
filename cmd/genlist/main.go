// Command genlist compacts the upstream SPDX license lists into the small
// JSON file that the spdx package embeds.
//
// The upstream files carry full license text and cross-reference metadata,
// which sbomlic does not need at runtime. Reducing them to identifiers and
// flags keeps the embedded data under a few dozen kilobytes and makes
// license-list updates reviewable as a plain diff.
//
// Usage:
//
//	go run ./cmd/genlist \
//		-licenses  https://raw.githubusercontent.com/spdx/license-list-data/v3.29.0/json/licenses.json \
//		-exceptions https://raw.githubusercontent.com/spdx/license-list-data/v3.29.0/json/exceptions.json \
//		-out       spdx/data/list.json
//
// Both inputs may also be local file paths.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// upstreamLicense is the subset of a spdx.org licenses.json entry that
// sbomlic consumes.
type upstreamLicense struct {
	LicenseID     string `json:"licenseId"`
	IsDeprecated  bool   `json:"isDeprecatedLicenseId"`
	IsOSIApproved bool   `json:"isOsiApproved"`
}

// upstreamException mirrors exceptions.json, which names its identifier field
// licenseExceptionId rather than licenseId.
type upstreamException struct {
	LicenseExceptionID string `json:"licenseExceptionId"`
	IsDeprecated       bool   `json:"isDeprecatedLicenseId"`
}

type upstreamLicenses struct {
	LicenseListVersion string            `json:"licenseListVersion"`
	Licenses           []upstreamLicense `json:"licenses"`
}

type upstreamExceptions struct {
	LicenseListVersion string              `json:"licenseListVersion"`
	Exceptions         []upstreamException `json:"exceptions"`
}

// compactEntry is one identifier in the generated file.
type compactEntry struct {
	ID         string `json:"id"`
	Deprecated bool   `json:"deprecated,omitempty"`
	OSI        bool   `json:"osi,omitempty"`
}

// compactList is the embedded data file.
type compactList struct {
	Version    string         `json:"version"`
	Licenses   []compactEntry `json:"licenses"`
	Exceptions []compactEntry `json:"exceptions"`
}

func main() {
	var (
		licenses   = flag.String("licenses", "", "URL or path of the SPDX licenses.json")
		exceptions = flag.String("exceptions", "", "URL or path of the SPDX exceptions.json")
		out        = flag.String("out", "spdx/data/list.json", "destination of the compacted list")
	)
	flag.Parse()

	if *licenses == "" || *exceptions == "" {
		fmt.Fprintln(os.Stderr, "genlist: -licenses and -exceptions are both required")
		os.Exit(2)
	}
	if err := run(*licenses, *exceptions, *out); err != nil {
		fmt.Fprintln(os.Stderr, "genlist:", err)
		os.Exit(1)
	}
}

func run(licensesSrc, exceptionsSrc, outPath string) error {
	licRaw, err := read(licensesSrc)
	if err != nil {
		return fmt.Errorf("read licenses: %w", err)
	}
	excRaw, err := read(exceptionsSrc)
	if err != nil {
		return fmt.Errorf("read exceptions: %w", err)
	}

	var lic upstreamLicenses
	if err := json.Unmarshal(licRaw, &lic); err != nil {
		return fmt.Errorf("decode licenses: %w", err)
	}
	var exc upstreamExceptions
	if err := json.Unmarshal(excRaw, &exc); err != nil {
		return fmt.Errorf("decode exceptions: %w", err)
	}
	if len(lic.Licenses) == 0 {
		return fmt.Errorf("decode licenses: no entries found, is this the right file?")
	}
	if len(exc.Exceptions) == 0 {
		return fmt.Errorf("decode exceptions: no entries found, is this the right file?")
	}

	version := lic.LicenseListVersion
	if version == "" {
		version = exc.LicenseListVersion
	}

	list := compactList{
		Version:    version,
		Licenses:   compactLicenses(lic.Licenses),
		Exceptions: compactExceptions(exc.Exceptions),
	}

	if dir := filepath.Dir(outPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(list); err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	if err := os.WriteFile(outPath, []byte(buf.String()), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", outPath, err)
	}

	fmt.Printf("genlist: wrote %s (version %s, %d licenses, %d exceptions)\n",
		outPath, version, len(list.Licenses), len(list.Exceptions))
	return nil
}

// compactLicenses converts and sorts upstream license entries so that
// regeneration produces a reviewable diff.
func compactLicenses(entries []upstreamLicense) []compactEntry {
	out := make([]compactEntry, 0, len(entries))
	for _, e := range entries {
		if e.LicenseID == "" {
			continue
		}
		out = append(out, compactEntry{
			ID:         e.LicenseID,
			Deprecated: e.IsDeprecated,
			OSI:        e.IsOSIApproved,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// compactExceptions does the same for exception entries. The SPDX Exceptions
// List has no OSI concept, so only the deprecation flag is carried over.
func compactExceptions(entries []upstreamException) []compactEntry {
	out := make([]compactEntry, 0, len(entries))
	for _, e := range entries {
		if e.LicenseExceptionID == "" {
			continue
		}
		out = append(out, compactEntry{
			ID:         e.LicenseExceptionID,
			Deprecated: e.IsDeprecated,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// read loads src from disk, or over HTTP when it looks like a URL.
func read(src string) ([]byte, error) {
	if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
		return os.ReadFile(src)
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Get(src)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", src, resp.Status)
	}
	const maxBytes = 32 << 20
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}
