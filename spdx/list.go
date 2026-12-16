package spdx

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

//go:embed data/list.json
var listJSON []byte

// Info describes a single identifier on an SPDX list.
type Info struct {
	// ID is the SPDX identifier, spelled exactly as the list defines it.
	ID string
	// Deprecated reports that SPDX marks the identifier as obsolete. New
	// documents should use the replacement identifier, but expressions that
	// use the old one remain parseable.
	Deprecated bool
	// OSIApproved reports that the Open Source Initiative approved the
	// licence. Only license identifiers carry a meaningful value; exceptions
	// always report false.
	OSIApproved bool
}

// Resolver answers whether identifiers appear on the SPDX lists. Implementations
// must be safe for concurrent use.
type Resolver interface {
	// License looks up a license identifier such as "Apache-2.0".
	License(id string) (Info, bool)
	// Exception looks up an exception identifier such as "LLVM-exception".
	Exception(id string) (Info, bool)
}

// Versioner is implemented by resolvers that know which SPDX License List
// release they were built from.
type Versioner interface {
	// Version is the SPDX License List release, such as "3.29.0".
	Version() string
}

// listEntry is one identifier in the embedded compact list.
type listEntry struct {
	ID         string `json:"id"`
	Deprecated bool   `json:"deprecated,omitempty"`
	OSI        bool   `json:"osi,omitempty"`
}

// listFile mirrors spdx/data/list.json, which ./cmd/genlist generates from the
// upstream SPDX data.
type listFile struct {
	Version    string      `json:"version"`
	Licenses   []listEntry `json:"licenses"`
	Exceptions []listEntry `json:"exceptions"`
}

// catalog is a Resolver over a parsed list file.
type catalog struct {
	version    string
	licenses   map[string]Info
	exceptions map[string]Info
}

func newCatalog(f listFile) *catalog {
	c := &catalog{
		version:    f.Version,
		licenses:   make(map[string]Info, len(f.Licenses)),
		exceptions: make(map[string]Info, len(f.Exceptions)),
	}
	for _, e := range f.Licenses {
		c.licenses[e.ID] = Info{ID: e.ID, Deprecated: e.Deprecated, OSIApproved: e.OSI}
	}
	for _, e := range f.Exceptions {
		c.exceptions[e.ID] = Info{ID: e.ID, Deprecated: e.Deprecated}
	}
	return c
}

func (c *catalog) License(id string) (Info, bool)   { i, ok := c.licenses[id]; return i, ok }
func (c *catalog) Exception(id string) (Info, bool) { i, ok := c.exceptions[id]; return i, ok }
func (c *catalog) Version() string                  { return c.version }

var (
	embeddedOnce sync.Once
	embedded     *catalog
	embeddedErr  error
)

// Embedded returns the resolver built from the SPDX License List compiled into
// the binary.
func Embedded() (Resolver, error) {
	embeddedOnce.Do(func() {
		var f listFile
		if err := json.Unmarshal(listJSON, &f); err != nil {
			embeddedErr = fmt.Errorf("spdx: embedded license list: %w", err)
			return
		}
		if len(f.Licenses) == 0 {
			embeddedErr = fmt.Errorf("spdx: embedded license list: no licenses found")
			return
		}
		embedded = newCatalog(f)
	})
	return embedded, embeddedErr
}

// MustEmbedded returns the embedded resolver, falling back to a resolver that
// knows every identifier.
//
// Falling back rather than panicking keeps a corrupt data file from breaking
// every caller: grammar checking still works, and Validate reports each
// identifier as unknown, which is visible instead of fatal.
func MustEmbedded() Resolver {
	r, err := Embedded()
	if err != nil {
		return AllowAll{}
	}
	return r
}

// EmbeddedVersion reports the SPDX License List release compiled into the
// binary, or the empty string when the embedded data cannot be read.
func EmbeddedVersion() string {
	r, err := Embedded()
	if err != nil {
		return ""
	}
	if v, ok := r.(Versioner); ok {
		return v.Version()
	}
	return ""
}

// Stats reports how many identifiers r knows and the SPDX release it came from.
// A resolver built by NewResolver from partial input reports the merged counts.
func Stats(r Resolver) (licenses, exceptions int, version string) {
	c, ok := r.(*catalog)
	if !ok {
		return 0, 0, ""
	}
	return len(c.licenses), len(c.exceptions), c.version
}

// officialLicense accepts the identifier field names used by both upstream
// files: licenses.json uses licenseId, exceptions.json uses
// licenseExceptionId.
type officialLicense struct {
	LicenseID          string `json:"licenseId"`
	LicenseExceptionID string `json:"licenseExceptionId"`
	IsDeprecated       bool   `json:"isDeprecatedLicenseId"`
	IsOSIApproved      bool   `json:"isOsiApproved"`
}

type officialLicensesFile struct {
	LicenseListVersion string            `json:"licenseListVersion"`
	Licenses           []officialLicense `json:"licenses"`
}

type officialExceptionsFile struct {
	LicenseListVersion string            `json:"licenseListVersion"`
	Exceptions         []officialLicense `json:"exceptions"`
}

// NewResolver builds a resolver from the raw contents of the files published at
// spdx.org/licenses/licenses.json and spdx.org/licenses/exceptions.json.
//
// Either argument may be nil, in which case that list falls back to the embedded
// copy. This lets a deployment track a newer license list than the release
// compiled into the binary, without rebuilding it.
func NewResolver(licensesJSON, exceptionsJSON []byte) (Resolver, error) {
	base, err := Embedded()
	if err != nil {
		return nil, err
	}
	fallback := base.(*catalog)

	f := listFile{Version: fallback.version}

	if len(licensesJSON) > 0 {
		var of officialLicensesFile
		if err := json.Unmarshal(licensesJSON, &of); err != nil {
			return nil, fmt.Errorf("spdx: decode licenses.json: %w", err)
		}
		if len(of.Licenses) == 0 {
			return nil, fmt.Errorf("spdx: decode licenses.json: no licenses found")
		}
		f.Licenses = make([]listEntry, 0, len(of.Licenses))
		for _, l := range of.Licenses {
			if l.LicenseID == "" {
				continue
			}
			f.Licenses = append(f.Licenses, listEntry{
				ID:         l.LicenseID,
				Deprecated: l.IsDeprecated,
				OSI:        l.IsOSIApproved,
			})
		}
		if of.LicenseListVersion != "" {
			f.Version = of.LicenseListVersion
		}
	} else {
		f.Licenses = entries(fallback.licenses, true)
	}

	if len(exceptionsJSON) > 0 {
		var of officialExceptionsFile
		if err := json.Unmarshal(exceptionsJSON, &of); err != nil {
			return nil, fmt.Errorf("spdx: decode exceptions.json: %w", err)
		}
		if len(of.Exceptions) == 0 {
			return nil, fmt.Errorf("spdx: decode exceptions.json: no exceptions found")
		}
		f.Exceptions = make([]listEntry, 0, len(of.Exceptions))
		for _, e := range of.Exceptions {
			id := e.LicenseExceptionID
			if id == "" {
				id = e.LicenseID
			}
			if id == "" {
				continue
			}
			f.Exceptions = append(f.Exceptions, listEntry{ID: id, Deprecated: e.IsDeprecated})
		}
		if of.LicenseListVersion != "" {
			f.Version = of.LicenseListVersion
		}
	} else {
		f.Exceptions = entries(fallback.exceptions, false)
	}

	return newCatalog(f), nil
}

// entries converts a lookup table back into the list form newCatalog expects.
// The osi flag selects whether to carry the OSI approval bit, which only
// licenses have.
func entries(m map[string]Info, osi bool) []listEntry {
	out := make([]listEntry, 0, len(m))
	for _, i := range m {
		e := listEntry{ID: i.ID, Deprecated: i.Deprecated}
		if osi {
			e.OSI = i.OSIApproved
		}
		out = append(out, e)
	}
	return out
}

// AllowAll is a Resolver that reports every identifier as known. Use it when
// only the expression grammar matters, such as when checking documents whose
// licence identifiers are not expected to come from the SPDX lists.
type AllowAll struct{}

// License implements Resolver.
func (AllowAll) License(id string) (Info, bool) { return Info{ID: id}, true }

// Exception implements Resolver.
func (AllowAll) Exception(id string) (Info, bool) { return Info{ID: id}, true }
