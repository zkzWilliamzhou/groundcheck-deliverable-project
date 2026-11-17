# Threat model

## Trust seam

Untrusted bytes enter through stdin, a file, or a certificate. They become tokens, findings, and JSON. The untrusted snippet never reaches a shell, an interpreter, or a subprocess argument. Introspection uses a fixed argv, `--help` and `--version`, against an executable resolved to a canonical path inside an allowlisted directory.

## Assets

- Your terminal state.
- Your filesystem outside the private probe cwd.
- Your process table.
- Your CI logs and code scanning alerts.
- The meaning of a grounding certificate.

## Attack surfaces and controls

| Surface | Attack | Control |
|---|---|---|
| Shell snippet | `$(...)`, backticks, pipes, redirects, heredocs, chaining | The parser rejects these constructs. It never builds an argv from snippet tokens. |
| Command identity | Unicode homoglyph, zero width, bidi override, smart quotes | ASCII command-name grammar. GC006 scans command and flag tokens. Text output escapes format characters. |
| PATH resolution | A fake `ls` earlier in PATH | The probe resolves an absolute canonical path inside non-writable allowlisted directories. It rejects symlinks that leave those roots. |
| Introspection argv | Argument injection | Snippet tokens never reach the child argv. The child sees only `--help` or `--version`. |
| Child process | Hang, huge output, daemon fork, file write | Wall-clock deadline, 128 KiB output cap, new session, process-group kill, RLIMIT_FSIZE, RLIMIT_CPU, and a private 0700 cwd removed after the call. |
| Environment | `LD_PRELOAD`, `PYTHONPATH`, locale drift, `HOME` config reads | A minimal static environment. The runner pins TMPDIR to the private cwd. |
| preexec_fn | Fork plus threads deadlock | The runner checks `threading.active_count()` and skips `preexec_fn` when threads are active. Timeout and output caps still hold. |
| Help output | ANSI escapes, OSC 8, title change, log forging | Output is opaque bytes. `sanitize_display` strips escape sequences and escapes controls. JSON uses ASCII escapes. |
| Certificate | Tampering, huge strings, type confusion, control characters | Strict schema validation, bounded strings and lists, a SHA-256 fingerprint over evidence, and C0 rejection. Cf format characters survive as evidence. |
| SARIF | URI injection, path traversal, terminal escapes | Repository-relative forward-slash URIs. All messages pass through the sanitizer. |
| Resources | ReDoS, stack overflow, memory exhaustion | Linear scans, no nested quantifiers, iterative parsing, hard ceilings on input, tokens, lines, findings, and certificate size. |
| Network | Data exfiltration or telemetry | No network imports. No auto update. No fetch during `check`, `certify`, `verify`, or `doctor`. |

## What the model does not cover

- A binary that performs side effects even when it sees `--help`. The probe bounds the child, yet it cannot make an arbitrary binary pure.
- Flags a subcommand hides from top-level help. GC008 names this gap instead of guessing.
- Config keys and environment variables with no read-only discovery interface. The 1.0 scope excludes them.
- Runtime behaviour of the pasted command. Grounding is evidence about an interface. It is not permission to run anything.

## Reporting a flaw

Read `SECURITY.md`. Send a description, a snippet, and the output you saw. Do not send secrets. The maintainers will confirm the finding, write a failing test, fix it, and add a review round.
