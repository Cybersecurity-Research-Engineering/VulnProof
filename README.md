# VulnProof

Offline, evidence-limited vulnerability verification and advisory triage.

## Safety contract
- Imports local SBOM/advisory/finding files only.
- Does not exploit, probe, authenticate to, or modify target systems.
- Distinguishes confirmed, rejected, and inconclusive outcomes; matching an advisory is not proof of exploitability.

## Status
Initial implementation is being developed on a review branch. Not production-ready.
