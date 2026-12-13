# VulnProof

Offline, evidence-limited package/advisory triage. VulnProof never attempts exploitation or target validation.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install .
vuln-proof --inventory inventory.json --advisories advisories.json
```

Inventory:

```json
{"assets":[{"asset_id":"host-1","components":[{"name":"urllib3","version":"1.26.0","ecosystem":"pypi"}]}]}
```

Advisories:

```json
{"advisories":[{"id":"CVE-EXAMPLE","package":"urllib3","ecosystem":"pypi","affected_versions":["1.26.0"]}]}
```

The initial matcher uses exact package, ecosystem and version strings. Results are labelled `potential_match`; they are not confirmed vulnerabilities or exploitability findings.

## Safety and limitations

Local files only; no network requests, exploit execution, authentication, or system modification. Version ranges, vendor backports, reachability and runtime exploitability are not evaluated. A non-match is not proof of safety. Inputs are bounded to 10 MB; duplicate JSON keys and invalid UTF-8 are rejected.

## Development

```bash
python -m pip install -e . pytest
pytest -q
```

CI covers Python 3.11–3.13. Not production-ready.
