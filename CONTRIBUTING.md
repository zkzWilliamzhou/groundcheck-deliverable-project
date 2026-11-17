# Contributing

## Setup

```sh
git clone <your fork>
cd groundcheck
PYTHONPATH=src python -m groundcheck doctor
python -m unittest discover -s tests
```

The runtime has zero dependencies. Dev tools stay optional.

## Change rules

- Add a failing test before you change behavior.
- Keep `python -m unittest discover -s tests` green.
- Keep `python tools/review_rounds.py verify` green.
- Run `python tools/contract_baseline.py verify` after any refactor.
- Keep rule ids, JSON field names, exit codes, and certificate schema stable in a patch release.
- Do not add a runtime dependency.
- Do not add a network call.
- Do not pass snippet tokens to a subprocess argv.

## Review gates

The nine rounds in `docs/REVIEW_LOG.md` describe the checks a change must survive. A new rule needs a test, a docs row, and a SARIF rule entry. A new probe target needs a bounded argv and a `MappingProbeRunner` test.

## Commit shape

One change per commit. Name the rule or module in the subject. Link the review round when the change fixes a finding.

## Conduct

Read `CODE_OF_CONDUCT.md`. Report flaws through `SECURITY.md`.
