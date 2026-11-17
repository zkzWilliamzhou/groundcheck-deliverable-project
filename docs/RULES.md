# Rule catalogue

Rule ids stay stable across patch releases. Run `groundcheck rules --format json` for the machine-readable copy.

| ID | Level | Name | Meaning |
|---|---|---|---|
| GC001 | error | command-unavailable | The binary has no local capability evidence. The probe did not find it in a non-writable allowlisted directory, or its help call failed. |
| GC002 | warning | flag-unsupported | A flag in the snippet does not appear in the installed binary help text. The check skips commands whose first positional argument names a known subcommand, since top-level help omits subcommand flags. |
| GC003 | warning | subcommand-unknown | The first positional argument does not appear among subcommands listed in the installed help text. |
| GC005 | error | unsafe-syntax | The parser rejected syntax that could imply evaluation, redirection, substitution, chaining, or expansion. |
| GC006 | error | unicode-trap | A command token or a flag token contains invisible, bidirectional, or confusable characters. Ordinary Unicode text in an argument does not trigger this rule. |
| GC007 | warning or note | destructive-intent | Tokens indicate destructive, privilege, or network intent. This is context, not a verdict. |
| GC008 | note | evidence-unavailable | A check could not run. The report names the gap. |
| GC009 | note, warning, or error | certificate-verdict | SARIF output from `verify` records `identical`, `compatible`, `missing_evidence`, or `incompatible`. The level follows the verdict. |
| GC011 | note | opaque-argument | An argument after `--` did not go through flag validation. |

## Coverage fields

`coverage` records `commands`, `rejected`, `probed`, `evidence_available`, `unverifiable`, `subcommand_flags_unchecked`, `probe_disabled`, and `rules_run`. A value of zero in `evidence_available` means the tool collected no local evidence. It never means the command passed.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | All checks that ran produced no error or warning finding |
| 1 | At least one error or warning finding, or a verdict of `incompatible` or `missing_evidence` |
| 2 | Invalid CLI usage |
| 3 | Runtime, input, or certificate failure |
| 124 | Reserved for a timeout |
| 130 | Interrupted |
