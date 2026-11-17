# Agent roles

Five specialised roles. Each has a mandate, an input, an output, and a rejection condition. The
manager owns acceptance.

## A1 Novelty and landscape scout

Mandate: find prior art that kills the idea. Never confirm the idea. Separate fact, inference, and
assumption. Record queries, dates, and search limits. Input: the one-paragraph product description.
Output: `research/research_novelty.md`. Rejection condition: unverified tool names, precise star
counts from mirror sites, or a claim of worldwide novelty. R1 rejected, R2 accepted.

## A2 Adversarial security red team

Mandate: enumerate concrete attack surfaces. Every finding needs an ID, severity, attack scenario,
stdlib mitigation, and a test case. No fabricated CVEs. Input: the product's trust boundary. Output:
`research/research_security.md`. Rejection condition: generic advice or fewer than 20 findings. R1
accepted with 35 findings.

## A3 Architecture and standards

Mandate: spec-backed packaging, module design, SARIF, CLI conventions, behaviour-preservation
protocol. Every code sample must be valid Python 3.9. Input: the module sketch. Output:
`research/research_architecture.md`. Rejection condition: invalid syntax in its own samples or
advice that contradicts its own compatibility rules. R1 rejected, R2 accepted after manager edit.

## A4 Implementation

Mandate: build the program to the frozen CLI contract. Tests first. Zero runtime dependencies.
Input: `docs/DESIGN.md`, `research/research_security.md`. Output: `src/`, `tests/`, packaging.
Rejection condition: any failing test, any dangerous API, any user token reaching a subprocess argv.
The manager runs each check in the terminal.

## A5 Review and red team

Mandate: nine rounds of real examination. Each round records a check, its evidence, any findings, and
its fix. Input: the built program. Output: `docs/REVIEW_LOG.md`. Rejection condition: a round with no
recorded finding and no evidence of the check running.

## A6 Architecture deepening

Mandate: apply the deletion test to the built codebase, publish a visual report, pick one candidate,
grill the decision, then refactor behind a frozen behaviour baseline. Input: the built program and
the frozen baseline. Output: `docs/ARCHITECTURE_REVIEW.html`, refactored source, a passing
`contract_baseline.py verify`. Rejection condition: any baseline difference.

## Manager

Owns grading, rejection, and final acceptance. Reads the artifact, not the summary. Keeps a dissent
log. Names the work that did not get done.
