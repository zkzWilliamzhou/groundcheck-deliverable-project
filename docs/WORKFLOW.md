# Workflow and quality gates

## Phases

| Phase | Work | Owner | Gate |
|---|---|---|---|
| P0 | Install skill source repos into `.agents/skills/_active` | Manager | 19 SKILL.md files present |
| P1 | Independent brainstorm, criteria, adversarial review | Manager | `docs/BRAINSTORM.md` signed off |
| P2 | Novelty, security, architecture research | 3 research agents | Manager grades each report; rejects thin work |
| P3 | Written design and frozen CLI contract | Manager | `docs/DESIGN.md` |
| P4 | Implementation with TDD | Implementation agent | All unit tests green |
| P5 | Nine review rounds with recorded findings and fixes | Review agent + Red-team agent | `docs/REVIEW_LOG.md`, every round re-run green |
| P6 | Architecture review and deepening refactor | Architecture agent | Contract baseline identical before and after |
| P7 | Release gate | Manager | Offline run, wheel build, docs, CI config |

## Strict manager protocol

Each agent gets a written mandate with inputs, output path, and acceptance criteria. On return the
manager checks the artifact against those criteria. A grade below B sends the agent back with a
numbered critique list. The agent rewrites its own artifact. The manager then verifies the fixes in
the file rather than trusting the agent's summary.

Applied in this session:

- Novelty agent: graded B-, returned with 7 numbered critiques. R2 verified: 26 references, rounded
  star figures, falsification section, honest novelty boundary.
- Architecture agent: graded C+ for invalid Python in its own 3.9 guidance. Returned with 8 numbered
  critiques. R2 verified: 4 Python blocks compile, `0xC3F7` valid, CLI collision resolved. Manager
  corrected one residual overclaim about interpreter versions.
- Security agent: accepted at 35 findings, 10 sources, one real CVE reference. Used as the checklist
  for review rounds.

## Nine review rounds

Each round runs a real check, records what it found, fixes it, and re-runs the full suite. Rounds are
listed in `docs/REVIEW_LOG.md`. No round is allowed to pass on an assertion alone.

1. Dangerous-API static scan.
2. Parser fuzz, 100,000 inputs, no crashes and no child processes.
3. Introspection limits: timeout, output cap, PATH hijack, environment scrub, private cwd.
4. Unicode and copy-paste forensics.
5. Output injection: terminal, JSON, SARIF, URI paths.
6. Certificate validation and determinism.
7. CLI contract and exit codes, golden baseline.
8. End-to-end adversarial corpus, complexity timing, offline run, byte-compile.
9. Architecture deepening, deletion test, and behavior-preservation baseline.

## Behaviour-preservation gate

Before P6, `tools/contract_baseline.py baseline` freezes exit code, stdout, stderr, and SHA-256 for
a fixed fixture set. After P6, `verify` must report zero differences. The architecture report lives
in `docs/ARCHITECTURE_REVIEW.html`. The refactor may change module boundaries, names, and control
flow. It may not change any contract a caller can observe.
