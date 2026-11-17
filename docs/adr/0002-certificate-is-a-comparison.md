# ADR 0002: a certificate is a comparison, not a portability guarantee

Date: 2026-11-13. Status: accepted.

## Decision

`verify` reports `identical`, `compatible`, `missing_evidence`, or `incompatible` by comparing a
stored certificate with a local certificate built during this run. It never claims that a command will run
on another host.

## Why

Shell built-ins, architecture, feature flags, and library versions can differ in ways help text does
not expose. Byte-identical certificates across hosts would be the wrong target.

## Consequences

- The fingerprint covers normalised commands, capabilities, and coverage. It excludes host-specific
  wall-clock time.
- Findings are not part of the fingerprint. The tool builds them per host.
- `missing_evidence` is a first-class verdict. A silent pass would be a bug.
