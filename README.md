# groundcheck

You paste a command from an LLM answer. It fails on your machine. The flag belongs to a newer release, or the answer came from macOS and you run Ubuntu CI.

groundcheck parses the command. It reads help text from allowlisted binaries installed here. It writes a certificate that a second machine can check. The untrusted snippet never reaches a shell, an interpreter, or a subprocess argument.

## 60 second demo

```sh
pipx install groundcheck
printf 'git commit --amend\n' | groundcheck check -
printf 'git commit --amend\n' | groundcheck certify - -o cert.json
groundcheck verify cert.json
```

`check` prints findings, a coverage count, and a note about evidence it could not collect. `certify` writes canonical JSON. `verify` compares a stored certificate with fresh local evidence and reports `identical`, `compatible`, `missing_evidence`, or `incompatible`.

## What you get

| Check | Result |
|---|---|
| Binary exists in a non-writable allowlisted directory | GC001 |
| Flag appears in the installed binary help text | GC002 |
| Subcommand appears in the installed binary help text | GC003 |
| Shell syntax that implies evaluation or redirection | GC005 |
| Invisible, bidirectional, or confusable characters | GC006 |
| Destructive, privilege, or network intent | GC007 |
| Evidence a check could not collect | GC008 |
| Certificate verdict in SARIF | GC009 |
| Argument after a `--` separator | GC011 |

## Three output formats

```sh
groundcheck check - --format text
groundcheck check - --format json
groundcheck check - --format sarif -o groundcheck.sarif
```

SARIF 2.1.0 feeds GitHub code scanning. JSON feeds scripts. Text feeds your terminal.

## What groundcheck does not prove

- It does not run the command.
- It does not predict side effects.
- It does not certify that a command is safe.
- It does not know flags hidden behind a subcommand until you probe that subcommand.
- It does not fetch anything from the network.

A clean report lists what it checked. Coverage names what it did not check. Missing evidence is a finding, never a pass.

## Install

```sh
pipx install groundcheck
# or
python -m pip install --no-deps groundcheck
# or, from a clone
PYTHONPATH=src python -m groundcheck --version
```

The runtime uses the Python 3.9 standard library. It has zero dependencies. It works offline.

## Use in CI

```yaml
- run: pipx install groundcheck
- run: groundcheck check README.md --markdown --format sarif -o groundcheck.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: groundcheck.sarif
```

You can also call the bundled composite action in `action.yml`.

## Docs

- `docs/DESIGN.md` records the intent, goals, and rejected approaches.
- `docs/BRAINSTORM.md` records the idea register, scoring, and decision log.
- `docs/RULES.md` lists every rule id.
- `docs/THREAT_MODEL.md` names the trust seam and the attacks it blocks.
- `docs/ARCHITECTURE.md` maps the modules.
- `docs/REVIEW_LOG.md` records nine examination rounds.
- `docs/ARCHITECTURE_REVIEW.html` shows the deletion test and the deepening refactor.
- `docs/WORKFLOW.md` and `docs/AGENTS.md` record the build workflow and agent mandates.
- `docs/GRILLING_LOG.md` records the self-grilling design tree and the manager decisions.

## Contribute

Read `CONTRIBUTING.md`. Run `python -m unittest discover -s tests`. Run `python tools/contract_baseline.py verify` before you send a refactor. Read `SECURITY.md` before you report a flaw.

## References

The structured idea review used Scientific Agent Skills. The arXiv record for the paper is v2, submitted 30 Aug 2026. The DOI and arXiv links resolve to the latest version.

Kassis, T., Agarwal, V., He, Y., Patel, D., & Brueckner, A. M. (2026). *Scientific Agent Skills: A Library of Procedural Knowledge for Research Agents*. arXiv:2609.00065. https://doi.org/10.48550/arXiv.2609.00065

## License

MIT. See `LICENSE`.
