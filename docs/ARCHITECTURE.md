# Module map

The CLI is a thin adapter. The pipeline module owns the chain. Pure modules make decisions. The probe adapter performs bounded effects.

| Module | Responsibility | Seam |
|---|---|---|
| `cli.py` | Parse argv, call the pipeline, route output, set exit codes | `main(argv) -> int` |
| `pipeline.py` | Snippets to commands to capabilities to analysis to certificate | `run_pipeline`, `run_verification` |
| `parser.py` | Tokenize and reject shell syntax | `parse_line`, `parse_all`, `extract_snippets` |
| `probe.py` | Resolve allowlisted binaries and read bounded help text | `ProbeRunner` protocol |
| `rules.py` | Versioned rule registry and analysis | `RuleRegistry`, `analyze` |
| `evidence.py` | Certificate build, validation, fingerprint, comparison | `build_certificate`, `verify_certificate` |
| `report.py` | Text, JSON, and SARIF rendering | `render`, `make_result` |
| `safety.py` | Bounds, hashes, sanitisation, Unicode forensics | `validate_input`, `canonical_json` |

## Data flow

1. `cli` reads bytes and calls `safety.validate_input`.
2. `parser.extract_snippets` returns line-numbered lines.
3. `pipeline.run_pipeline` parses them, probes each distinct command, and calls `rules.analyze`.
4. `evidence.build_certificate` records the evidence and its fingerprint.
5. `report.render` emits text, JSON, or SARIF.
6. `verify` calls `pipeline.run_verification`, which recomputes local evidence and calls `evidence.verify_certificate`.

## Packaging

`pyproject.toml` declares the build backend. `setup.cfg` and a thin `setup.py` carry the package metadata and console script. The build host ships setuptools 59.6.0, which predates PEP 621 `[project]` metadata support. The fallback keeps the wheel reproducible on that host without a network fetch.

## Test seams

`MappingProbeRunner` satisfies `ProbeRunner` in unit tests. `NullProbe` powers `--no-probe`. `SubprocessProbeRunner` is the production adapter. Tests never need a real binary to exercise the core.

## Deletion test

`version.py` held one constant behind one import. Deleting it moved one line into `__init__.py` and removed a shallow module. `pipeline.py` absorbed the chain duplicated across `check`, `certify`, and `verify`. Deleting it would push that chain back into three call sites. The module earns its place.

See `docs/ARCHITECTURE_REVIEW.html` for the candidate cards, diagrams, and the grilling record.
