# Design: groundcheck

## Intent and why

You paste a command from an LLM answer into a terminal. It fails because the flag belongs to a newer
version of the tool, or because the answer came from macOS and you are on Ubuntu CI. Existing tools
explain shell syntax, lint scripts, or scan docs for risky words. None of them records what the
toolchain on your machine accepts and lets a second machine check the same claim.

`groundcheck` turns local capability observations into portable, verifiable evidence. It does this
without network access and without runtime dependencies.

## Goals

- Answer "does this command work on this machine" in one command with no configuration.
- Produce a certificate that a different machine can re-verify, with an explicit comparison result.
- Report what was not checked. A clean report must never read as a safety guarantee.
- Never pass the untrusted snippet to a shell or an interpreter.
- Emit SARIF 2.1.0 so CI can surface findings in GitHub code scanning.

## Non-goals

- Predicting runtime side effects or proving a command is safe.
- Executing the snippet, even in a sandbox.
- Replacing ShellCheck, a package manager, or a container runtime.
- Fetching anything from the network.

## Anti-goals

A tool that prints "safe" would be a failure even if the code works. So would a tool that needs a
config file before its first useful run, or one that treats missing evidence as a pass without naming it.

## Constraints

- Python 3.9+ standard library only. No runtime dependencies.
- Bounded input, bounded output, bounded subprocess time, bounded memory.
- Deterministic output for a given input and probe result. No timestamps inside the fingerprint.
- Exit codes: 0 clean, 1 findings, 2 usage, 3 runtime failure.
- The introspection argv is a fixed constant. No user token ever reaches a subprocess argument.

## Approaches considered

**A. Static rule pack.** Parse the snippet and check it against a bundled table of known flags per
tool. Cheap and deterministic. Rejected: the table goes stale, and RunbookProof already documents
this model. It cannot answer "your installed version".

**B. Execute the snippet in a sandbox.** Highest fidelity. Rejected: it breaks the trust model, needs
a container runtime, and makes the tool harder to install than the problem it solves.

**C. Bounded local introspection plus a portable certificate.** Parse the snippet with a bounded tokenizer, resolve
allowlisted binaries to canonical paths, read their `--help` and `--version` under strict limits,
compare tokens against that evidence, and record the evidence in a certificate that another host can
re-verify. Chosen. It answers the local question, keeps the never-execute contract, and produces the
shareable artifact the other two lack.

Approach C was chosen by the manager. The user delegated all design decisions and asked for work to
start, which waives the interactive approval gate.

## What the builder gets

Module boundaries in `docs/ARCHITECTURE.md`, rule catalogue in `docs/RULES.md`, threat model in
`docs/THREAT_MODEL.md`, and a behaviour baseline in `tests/fixtures/baseline.json`. The CLI surface
is frozen: `check`, `certify`, `verify`, `doctor`, `rules`.

The builder must keep the probe behind an injected runner seam so unit tests never spawn a real
process. Integration tests that do spawn processes live in a separate file and are marked.
