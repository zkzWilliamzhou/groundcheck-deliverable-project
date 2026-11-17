# Brainstorm register: a program worth 105k GitHub stars

Session date: 2026-11-13. Method: independent generation, silent sharing, structural clustering,
predeclared criteria, adversarial review, bounded evidence check, decision log. Every statement is
labelled **idea**, **assumption**, **prediction**, **located evidence**, or **decision**.

## 1. Scope

Focal question: what should we build so that a developer gets value in the first 60 seconds, the
function has no verified equivalent, and the project has a credible path to very large adoption?

- Purpose: a working, tested, shippable open-source program plus the plan and workflow that produced it.
- Audience: developers who copy shell commands from an LLM answer, a README, a blog post, or a runbook.
- Decision owner: the manager role (this session acts as owner; the user delegated the choice).
- Time horizon: a release candidate in one working session, adoption over years.

Constraints, labelled:

| Constraint | Label | Note |
|---|---|---|
| Must be a real, runnable program with tests | real | No slideware |
| Must not claim worldwide novelty without proof | real | A bounded search cannot prove non-existence |
| Must run offline with zero runtime dependencies | assumption | Chosen for trust and install friction |
| Must never execute the untrusted snippet | real | Core safety contract |
| Star count above 105,000 | assumed target | An outcome, not a spec. Treated as an aspiration |
| Language: Python 3.9+ stdlib | negotiable | Chosen; a Go or Rust port is possible later |
| No user interview | real | The user said to start work and not stop |

Out of scope: a hosted service, telemetry, a browser UI, paid features, a mobile app.

Prohibited outputs: malware, working exploit code, fabricated benchmarks, fabricated CVEs, claims
that a clean report means a command is safe to run.

## 2. Independent generation

Eight candidates, written before any web search or agent output. Origin: AI-assisted, manager session.

| ID | One-sentence statement | Assumptions | What would disconfirm it |
|---|---|---|---|
| I1 | `groundcheck`: verify a pasted shell snippet against the toolchain installed on this machine, without executing the snippet, and emit a portable certificate that another machine can re-verify. | Help text exposes enough of a binary's interface; developers paste commands often. | An existing tool already emits cross-host certificates from local binary evidence. |
| I2 | `stranger`: run a README's setup instructions in a clean container as an unprivileged outsider and report the exact missing step. | Containers are available; README commands are extractable. | Existing doc testers already do full clean-room bootstrap verification. |
| I3 | `prompt-diff`: an append-only change ledger that attributes every file change to a specific AI agent prompt and lets you revert one prompt. | Agents can be instrumented; users want per-prompt undo. | Git plus hooks already gives this to teams that want it. |
| I4 | `claimdiff`: check claims in documentation against actual code behaviour and flag drift. | A parser can extract claims from code. | High false-positive rate makes it noise. |
| I5 | `dead-config`: find config keys and env vars the code reads but never documents, and the reverse. | Static analysis reaches enough config reads. | Frameworks expose this already. |
| I6 | `envline`: record why a command worked yesterday and replay the environment delta today. | Environment capture is cheap. | Reproducibility tools already own this. |
| I7 | `ghostdeps`: find declared dependencies that no code imports and open a safe removal PR. | A static import pass can resolve imports. | Package managers ship this. |
| I8 | `intent-xray`: derive a capability manifest for a command, showing network, write, and privilege intent before you run it. | Intent is inferable from tokens and help text. | Static analysers already cover it. |

## 3. Silent share, then what is missing

Concerns raised without evaluating:

- I1's "never execute" claim is weaker than it sounds. Introspection still runs `--help` on a binary.
- I2 needs a container runtime. That raises install friction and a real sandbox escape surface.
- I3 competes with git, which everyone already has.
- I4 and I5 produce lint noise. Developers uninstall noisy linters.
- I6 and I7 exist in pieces already.
- I8 alone is a linter. Combined with I1 it becomes an evidence layer.
- Nobody proposed a shareable artifact. That is the distribution hook.

Missing perspective: a CI runner on a different OS. That gap produced the certificate idea in I1.

## 4. Structural clustering

| Cluster | Members | Shared mechanism |
|---|---|---|
| C-A Trust a command you are about to run | I1, I8 | Compare tokens with local evidence, never execute |
| C-B Docs versus reality | I2, I4, I5, I7 | Execute or compare docs with code at parse time |
| C-C Changes versus time | I3, I6 | Record and replay state |
| C-D Hygiene | I7 | Remove unused declarations |

I1 and I8 were merged. I2 was kept as a rejected alternative because its container requirement
conflicts with the zero-dependency constraint.

## 5. Predeclared criteria

Weights fixed before scoring. Scale 1 to 5, 5 best. Ranges show uncertainty.

| Criterion | Weight | Anchor for 5 | Anchor for 1 |
|---|---:|---|---|
| Novelty relative to checked prior art | 0.20 | No verified equivalent combination | A mature tool does all of it |
| Universality of the pain | 0.20 | Most developers hit this pain each week | Niche audience |
| Time to first value | 0.15 | One command, under 60 seconds | Setup or config needed |
| Shareability and demo | 0.15 | Output worth posting | Invisible result |
| Buildable now, zero runtime deps | 0.10 | Stdlib only, tested here with no runtime deps | Needs infrastructure |
| Safety and controllability | 0.10 | Fail closed, bounded, offline | Executes untrusted input |
| Extensibility and ecosystem | 0.10 | CI, editor, package manager hooks | Single dead-end command |

## 6. Raw ratings

| Cluster | Novelty | Pain | Speed | Share | Build | Safety | Extend | Weighted |
|---|---|---|---|---|---|---|---|---|
| C-A (I1+I8) | 4 (3-5) | 5 (4-5) | 5 | 4 (3-5) | 5 | 4 (3-5) | 5 | 4.65 |
| C-B (I2) | 4 | 4 | 2 | 4 | 2 | 2 | 3 | 3.20 |
| C-C (I3+I6) | 3 | 3 | 3 | 3 | 4 | 3 | 3 | 3.15 |
| C-D (I7) | 2 | 3 | 4 | 2 | 5 | 5 | 2 | 3.05 |

Dissent: prior art controls C-A's novelty score. It drops to 2 if a cross-host
certificate tool exists. That risk stayed visible instead of being averaged away.

## 7. Adversarial review

Reviewer mandate: find what makes the leading idea wrong, not confirm it.

1. **What observation would make C-A uninformative?** If local `--help` output does not contain the
   flags a developer cares about, the verdict is "unverifiable" most of the time. Mitigation: emit an
   explicit coverage field and never present "not checked" as "passed". Residual: help text varies by tool.
2. **Alternative explanation for the same result?** A developer may paste a command that is valid but
   still destructive. Grounding is not safety. Mitigation: separate intent classification from
   validity, and say so in the README.
3. **Hidden dependency?** A certificate produced on macOS may disagree with Ubuntu CI for reasons the
   tool cannot see, such as shell built-ins, architecture, or feature flags. Mitigation: call the
   re-verification result a comparison, not a portability guarantee.
4. **Is an attractive technology driving the preference?** The certificate idea is fashionable.
   Mitigation: keep the core small and make the certificate optional. `check` must work alone.
5. **Could this cause harm?** A clean report could be read as permission to run a dangerous command.
   Mitigation: never print "safe". Print what was checked and what was not.

## 8. Bounded evidence check

Located evidence, from the three research reports in `research/`:

- ShellCheck lints shell syntax against a shell dialect. It does not query the installed binary.
- explainshell matches arguments to man pages from a chosen distribution.
- RunbookProof scans commands in Markdown without running them and emits JSON and SARIF. It does not document
  local binary introspection or portable certificates.
- cmdpeek parses the installed binary's `--help` into an interactive command builder.
- ShellSentry scans for risky patterns and emits SARIF. It does not establish version-specific flags.
- Documentation testers such as pytest-codeblocks and Sphinx doctest execute code blocks. That is a
  different trust model.
- Third-party catalogs put Oh My Zsh near 190,000 stars and ShellCheck near 40,000 stars. These are
  rounded, low-confidence snapshots. The research agent downgraded the 105,000 target to an upper
  tail and proposed 10,000 to 25,000 as an early success threshold.

Status per idea: `search-incomplete` for worldwide novelty, `support-located` for the composition
gap, `challenge-located` for the adoption target.

Reopened generation after the evidence check produced two changes: drop any claim of being first,
and centre the product on the portable grounding certificate with explicit coverage. No new idea beat
C-A.

## 9. Decision

**Decision:** build C-A as `groundcheck`, a stdlib-only CLI whose core never executes the untrusted
snippet. Ship four subcommands: `check`, `certify`, `verify`, `doctor`. Emit text, canonical JSON,
and SARIF 2.1.0. Publish a threat model that states what the tool does not prove.

**Rejected:** I2 (container dependency and sandbox surface), I3 (git already owns undo), I4 and I5
(lint noise), I6 and I7 (existing coverage).

**Unresolved risks:** help-text coverage, false authority of a clean report, cross-host disagreement.

**Owner and revisit trigger:** the manager. Revisit the direction if a primary source shows a tool
that already emits cross-host grounding certificates from local binary evidence, or if measured
"unverifiable" rates exceed 40 percent on a corpus of real README commands.

**Honest limits:** the 105,000-star target is an aspiration. The build cannot cause stars. A bounded
search did not find an equivalent end-to-end product; that is not proof that none exists.

## 10. References

The structured idea review used Scientific Agent Skills. The arXiv record for the paper is v2, submitted 30 Aug 2026. The DOI and arXiv links resolve to the latest version.

Kassis, T., Agarwal, V., He, Y., Patel, D., & Brueckner, A. M. (2026). *Scientific Agent Skills: A Library of Procedural Knowledge for Research Agents*. arXiv:2609.00065. https://doi.org/10.48550/arXiv.2609.00065
