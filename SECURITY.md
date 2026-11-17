# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

## Report a flaw

Open a private security advisory or contact the maintainers through the repository security page. Include:

- the command you ran,
- the snippet or certificate you supplied,
- the output and exit code,
- the effect you observed.

Leave secrets out of the report. Do not paste production certificates with private paths.

## Response

The maintainers confirm the report, write a failing test, fix the flaw, add a review round, and publish a release note. They credit reporters who want credit.

## Scope

The threat model in `docs/THREAT_MODEL.md` defines the trust seam. Findings about a binary that misbehaves when it sees `--help` belong to that binary's upstream project. groundcheck bounds such a child with a private cwd, a deadline, an output cap, and a process-group kill.

## Hard rules

- No snippet execution.
- No network calls.
- No runtime dependencies.
- No unsafe deserialization.
- No raw control characters in output.
