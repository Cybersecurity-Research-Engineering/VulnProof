# VulnProof

Offline, evidence-limited package and advisory triage. VulnProof does not exploit, probe, authenticate to, or modify target systems.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install .
vuln-proof --inventory inventory.json --advisories advisories.json
```

Inventory:

```json
{
  "assets": [
    {
      "asset_id": "host-1",
      "components": [
        {"name": "urllib3", "version": "1.26.0", "ecosystem": "PyPI"}
      ]
    }
  ]
}
```

VulnProof accepts both its compact legacy advisory input and OSV-format advisory records.

Compact legacy example:

```json
{
  "advisories": [
    {
      "id": "CVE-EXAMPLE",
      "package": "urllib3",
      "ecosystem": "PyPI",
      "affected_versions": ["1.26.0"]
    }
  ]
}
```

OSV range example:

```json
{
  "advisories": [
    {
      "id": "GHSA-EXAMPLE",
      "affected": [
        {
          "package": {"name": "urllib3", "ecosystem": "PyPI"},
          "ranges": [
            {
              "type": "ECOSYSTEM",
              "events": [
                {"introduced": "1.0"},
                {"fixed": "2.0"}
              ]
            }
          ]
        }
      ]
    }
  ]
}
```

A fixed boundary is exclusive: versions below the fixed version are within the introduced range, while the fixed version itself is not. `last_affected` is inclusive. Enumerated `affected[].versions` entries are checked exactly. Multiple ranges are treated as a union. OSV `GIT` ranges are reported as inconclusive because repository ancestry is not available in this local-file workflow.

## Version semantics

For OSV `ECOSYSTEM` ranges, VulnProof selects a comparator by the ecosystem identifier; a distro release suffix is retained as part of package identity.

| Ecosystem family | Version semantics |
|---|---|
| PyPI | PEP 440 via the maintained `packaging` implementation |
| npm, Go, crates.io, SwiftURL, Kubernetes | Strict SemVer 2.0 |
| Debian, Ubuntu, Raspberry Pi OS | Debian version ordering, including epoch, tilde, upstream version and distro revision |
| AlmaLinux, Azure Linux, Mageia, openSUSE, Photon OS, Red Hat, Rocky Linux, SUSE | RPM EVR ordering, including epoch, version, release, tilde and caret |
| Arch Linux | ALPM/libalpm-style epoch, version and optional package-release ordering |
| Other ecosystems | Enumerated exact versions are supported; unsupported range comparisons are inconclusive |

OSV `SEMVER` ranges always use strict SemVer 2.0 independent of the package ecosystem. Ecosystem-specific comparisons are not guessed from version strings. Unsupported or malformed values return an inconclusive evaluation instead of being treated as safe.

For distro packages, match the advisory ecosystem release to the inventory release (for example, `Debian:12` or `Rocky Linux:9`). This is how distro-maintained backports and package revisions are assessed: VulnProof does not infer a fix from an upstream version number when the distribution advisory does not say so.

## Interpretation

- `potential_match` means the installed component is covered by explicit advisory versions or a supported affected range. It is not proof of reachability or exploitability.
- `inconclusive` means the package identity matches but its range cannot be safely evaluated with an implemented version scheme.
- No result is not proof that the package is safe. Missing advisories, unmodeled package names, vendor-specific metadata, runtime reachability, and configuration can change risk.
- PURL values are used as an additional identity consistency check when both inventory and advisory provide them.
- The OSV wildcard package name `*` is supported within an exact ecosystem identity.

## Safety and limitations

Local-file processing only. There are no network requests, exploit execution, authentication attempts, target validation, or system modifications. Input JSON is limited to 10 MB per file; duplicate keys, invalid UTF-8, and non-standard numeric constants are rejected. Version ordering is implemented only for the families listed above. Package naming aliases, binary/source package mappings, architecture-specific applicability and vendor advisory semantics must be supplied by trusted inventory/advisory data.

## Development

```bash
python -m pip install -e . pytest
pytest -q
```

CI covers Python 3.11–3.13. This is an MVP, not a production-readiness or security-effectiveness claim.
