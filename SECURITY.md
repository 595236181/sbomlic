# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| latest release | yes |
| previous minor | best effort |
| anything older | no |

Fixes land on the default branch and ship in the next release. There is no
backport commitment for a tool at v0.x.

## What sbomlic touches

sbomlic is designed to run on documents you do not trust, so the attack surface is
worth stating precisely.

**It makes no network requests at run time.** The SPDX licence list is embedded at
build time, and `check`, `validate` and `parse` work entirely offline. The
`-licenses` and `-exceptions` flags read local files only. The one program that
does reach the network is `cmd/genlist`, a build-time utility you run deliberately.

**It does not execute anything it reads.** SBOM fields are compared against
identifier tables. No value is passed to a shell, loaded as a plugin, or used to
build a path.

**It does not write.** Every command is read-only apart from `genlist -out`, and no
command needs credentials or environment secrets.

## Known limitations

These are real properties of the current implementation, not theoretical concerns.

- **Recursion depth on deeply nested JSON.** `sbom.walkJSON` recurses through the
  document, so a crafted file with very deep nesting grows the goroutine stack.
  Go terminates the process rather than corrupting memory, so the practical
  outcome is a crash, not code execution. If you run sbomlic on untrusted uploads
  in a service, put it in a subprocess with a memory limit.
- **No file size limit.** `ScanFile` reads the whole document into memory. The same
  subprocess advice applies to untrusted input.
- **Licence conclusions are not security advice.** sbomlic reports whether an
  expression is well formed and current. It does not decide whether a licence is
  safe for your use, and a clean run is not a compliance sign-off.

## Reporting a vulnerability

Use [GitHub Private Vulnerability Reporting](https://github.com/595236181/sbomlic/security/advisories/new)
rather than a public issue. If you cannot reach that, open a blank issue titled
`security` with no detail and a maintainer will follow up privately.

Please give a reasonable window before disclosure. For a command-line tool with no
daemon and no privileged operation, the interesting reports are mostly about
parsing robustness, and those are welcome.
