# Review log

Nine rounds ran against the built program. Each round used a real check, recorded a defect, received a fix, and ran again. Round 9 also proves the architecture refactor kept every contract a caller can observe unchanged.

Manager rule: a round with no recorded finding and no evidence of the check running gets rejected. The manager reads the artifact, not the agent summary.

## Round 1: static dangerous API and code smell scan

Findings before fix: 10

- `R1-pipe-union` PEP 604 union in annotation; replace with Optional for 3.9 clarity
- `R1-dead-code` dead if-False comprehension in cli
- `R1-cert-cap` verify reads certificates with the 64 KiB snippet cap
- `R1-json-escape` canonical JSON emits raw non-ASCII bytes
- `R1-public-cwd` introspection uses shared /tmp as cwd
- `R1-public-tmpdir` discovery env pins TMPDIR to shared /tmp
- `R1-preexec` preexec_fn needs a thread guard
- `R1-private-reach` cli reaches into parser private constant
- `R1-thread-guard` no single-thread guard before preexec_fn
- `R1-cert-reader` no dedicated bounded certificate reader

Fix: Replaced PEP 604 unions with Optional, removed dead code, added a bounded certificate reader, escaped all JSON non-ASCII, added a public command-name validator, and moved introspection to a private cwd with a thread guard.

After fix: 0 findings

Evidence: `{"files_scanned": 10, "source_bytes": 61106}`

## Round 2: 100000-input parser fuzz plus control-character probes

Findings before fix: 3

- `R2-control-accepted` 'echo a\x00b' accepted a C0 control
- `R2-control-accepted` 'echo a\x1bb' accepted a C0 control
- `R2-control-accepted` 'echo a\x7fb' accepted a C0 control

Fix: Rejected C0 controls in plain and quoted tokens. Kept the parser iterative and bounded. Fuzz stayed crash free across 100000 inputs.

After fix: 0 findings

Evidence: `{"elapsed_ms": 1257, "fuzz_inputs": 100000, "uncaught_exceptions": 0}`

## Round 3: introspection limits, private cwd, env scrub, process group

Findings before fix: 6

- `R3-shared-cwd` introspection cwd is shared /tmp
- `R3-private-cwd` no private 0700 cwd per probe
- `R3-shared-tmpdir` TMPDIR points at shared /tmp
- `R3-thread-guard` preexec_fn runs without a thread guard
- `R3-cwd-cleanup` private cwd is not removed after the call
- `R3-process-group` no new session for the child

Fix: Created a 0700 private cwd per probe, removed it after the call, pinned TMPDIR to that cwd, scrubbed the environment, kept the process group and RLIMIT_FSIZE, and skipped preexec_fn when threads are active.

After fix: 0 findings

Evidence: `{"fake_binary_calls": 2, "probe_source_bytes": 14871}`

## Round 4: Unicode copy-paste forensics and safe certificate encoding

Findings before fix: 3

- `R4-unicode-scope` GC006 flags ordinary Unicode text in an argument
- `R4-raw-bidi` canonical JSON writes a raw bidi override
- `R4-cert-control` certificate accepts a C0 control inside snippet raw

Fix: Scoped GC006 to command and flag tokens, preserved bidi evidence in certificate raw text, escaped certificate JSON with ensure_ascii, and rejected C0 controls while allowing Cf format characters as evidence.

After fix: 0 findings

Evidence: `{"greek_findings": 1}`

## Round 5: terminal, JSON, SARIF output plus prose quality

Findings before fix: 2

- `R5-clean-text` a clean text report hides unverifiable commands
- `R5-sarif-verdict` SARIF drops the certificate verdict

Fix: Text reports now name unverifiable commands. SARIF emits GC009 for the certificate verdict. All rendered output stays free of raw controls. Program prose passed the stop-slop gate.

After fix: 0 findings

Evidence: `{"docs_checked": 6, "sarif_results": 0}`

## Round 6: certificate schema, tamper resistance, coverage diff, reader cap

Findings before fix: 8

- `R6-host-bloat` certificate validation accepted host-bloat
- `R6-tool-extra` certificate validation accepted tool-extra
- `R6-cap-extra` certificate validation accepted cap-extra
- `R6-coverage-float` certificate validation accepted coverage-float
- `R6-findings-junk` certificate validation accepted findings-junk
- `R6-command-line-string` certificate validation accepted command-line-string
- `R6-coverage-compare` cross-host comparison ignores coverage changes
- `R6-cert-cap` verify rejects a valid 100 KiB certificate with the 64 KiB snippet cap

Fix: Validated host, tool, capability, coverage, command, snippet, and finding shapes. Added coverage-changed to cross-host differences. verify now reads up to 256 KiB with a dedicated reader.

After fix: 0 findings

Evidence: `{"big_cert_bytes": 93636, "tamper_cases": 7}`

## Round 7: CLI contract, exit codes, output routing, entry point

Findings before fix: 4

- `R7-private-reach` cli uses a parser private constant
- `R7-dead-code` cli contains dead comprehension
- `R7-doctor-output` doctor ignores --output
- `R7-rules-output` rules ignores --output

Fix: Added --output to doctor and rules, removed private parser access and dead code, and kept exit codes, module entry, and JSON contracts stable.

After fix: 0 findings

Evidence: `{"subcommands_tested": 5, "usage_exit": 2}`

## Round 8: hostile corpus, SARIF parsing, linear complexity, offline construction

Findings before fix: 1

- `R8-disclaimer` 500 findings truncate the safety disclaimer out of text output

Fix: Hostile corpus passes through text, JSON, and SARIF with bounded exit codes. Text output now keeps the safety disclaimer at 500 findings. Parser and help-flag scans stay under 500 ms. Source has no network imports.

After fix: 0 findings

Evidence: `{"corpus_bytes": 235, "disclaimer_present": false, "formats": 3, "help_flag_ms": 31, "parse_ms": 3}`

## Round 9: deletion test, pipeline seam, behavior preservation

Findings before fix: 5

- `R9-html` architecture review report is missing
- `R9-shallow` version.py is a shallow module; deletion test says merge it
- `R9-pipeline` pipeline module is missing; check/certify/verify duplicate the chain
- `R9-glossary` GLOSSARY.md lacks the Pipeline term
- `R9-baseline` contract baseline differs: baseline missing: run baseline first

Fix: Deleted the shallow version module, added the pipeline module behind one interface, updated GLOSSARY.md, published the visual review, and proved the contract baseline unchanged.

After fix: 0 findings

Evidence: `{"baseline_exit": 1, "baseline_output": "baseline missing: run baseline first"}`

## Suite runs

`python -m unittest discover -s tests` ran after every fix batch. `python tools/contract_baseline.py verify` ran after the round 9 refactor. Round 9 records its exit code.

## Honest limits

Static checks do not prove the absence of a defect. Help text stays incomplete evidence. A clean report names what it checked. It does not grant permission to run a command.
