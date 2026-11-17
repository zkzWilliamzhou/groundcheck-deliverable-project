# ADR 0001: never execute the untrusted snippet

Date: 2026-11-13. Status: accepted.

## Decision

`groundcheck` parses the snippet. It never passes the snippet, or any token derived from it, to a
shell, an interpreter, or a subprocess argument. Introspection uses a fixed argv such as `["--help"]`
against an executable resolved to a canonical path inside an allowlisted directory.

## Why

Documentation testers and sandbox runners already execute commands. That gives higher fidelity but
changes the trust model and raises install friction. A verifier that runs what it verifies is hard to
recommend in CI.

## Consequences

- The tool cannot prove runtime behaviour. It reports coverage instead of safety.
- Snippet tokens never reach a subprocess argv, so argument injection through those tokens cannot
  occur.
- Help text is incomplete evidence. The report must say when a check could not be performed.
- A future dry-run companion would be a separate, opt-in command with its own ADR.
