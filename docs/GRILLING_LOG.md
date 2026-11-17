# Grilling log

## Scope

The manager ran the grilling skill against the plan for `groundcheck`. The user delegated all design decisions and asked for work to continue, so the manager answered each frontier with a recommended answer and closed the tree. The manager used facts from the code, the tests, and the research reports. No user answer remained open.

## Design tree

| Branch | Prerequisite | Decision |
|---|---|---|
| Gap and novelty | Bounded prior-art check | Accept a composition gap, not a claim of worldwide novelty |
| Trust model | Never-execute contract | Keep untrusted bytes away from shell, interpreter, and child argv |
| Product shape | Certificate idea | Ship `check`, `certify`, `verify`, and `doctor` |
| Runtime | Zero-dependency goal | Use Python 3.9 stdlib and stay offline |
| Adoption | 105,000-star target | Record the target as an aspiration |
| Reports | Coverage semantics | Name gaps and keep a fixed disclaimer |
| Outputs | CI and scripts | Emit text, canonical JSON, and SARIF 2.1.0 |
| Architecture | Deletion test | Add the deep pipeline module and delete `version.py` |
| Safety | Threat model | Bound parser, probe, certificate, and output |
| Release | Quality gates | Tests, baseline, wheel, and zip |

## Round 1: frontier

❓ **Q1** - **Is the gap real?** A bounded search found no end-to-end product that emits cross-host grounding certificates from local binary evidence. Do you accept the gap with this limit?

➡️ Yes. Accept the gap. Keep the novelty claim bounded.

---

❓ **Q2** - **Will the snippet ever reach a shell or interpreter?** Do you accept a never-execute contract for the untrusted snippet?

➡️ Yes. Accept it. Introspection uses fixed argv, allowlisted dirs, and a private cwd.

---

❓ **Q3** - **Does a portable certificate belong in 1.0?** Do you want `check`, `certify`, `verify`, and `doctor`?

➡️ Yes. Ship all four subcommands.

---

❓ **Q4** - **Can the runtime stay offline and dependency free?** Do you accept Python 3.9 stdlib with zero runtime deps?

➡️ Yes. Keep the runtime offline and dependency free.

---

❓ **Q5** - **Can the build promise 105,000 stars?** Do you accept a target that the build cannot cause?

➡️ No. Record the target as an aspiration and set 10,000 to 25,000 as an early threshold.

## Round 2: decisions that opened after round 1

❓ **Q6** - **Should rules compare tokens with installed help text?** Do you want flag and subcommand checks with named coverage gaps?

➡️ Yes. Report flags and subcommands that help text omits, and name coverage gaps.

---

❓ **Q7** - **Can a clean report say a command is safe?** Do you accept a fixed disclaimer and a count of unverifiable commands?

➡️ No. Print what the tool checked, what it skipped, and a fixed disclaimer.

---

❓ **Q8** - **Which output formats should ship?** Do you accept text, canonical JSON, and SARIF 2.1.0?

➡️ Yes. Ship all three formats.

---

❓ **Q9** - **Does the pipeline module earn a seam?** Do you accept two adapters at the `ProbeRunner` seam?

➡️ Yes. Two adapters satisfy `ProbeRunner`, and the deletion test gives the module depth.

---

❓ **Q10** - **What controls cover Unicode, PATH, and child processes?** Do you accept fixed argv, allowlisted dirs, private cwd, scrubbed env, deadline, output cap, and process group?

➡️ Yes. Ship the full control set.

## Round 3: facts from the built program

❓ **Q11** - **How many examination rounds count as enough?** Do you accept nine rounds, with eight targeted rounds plus the architecture round?

➡️ Yes. Nine rounds.

---

❓ **Q12** - **Which agents own the work?** Do you accept novelty, security, architecture, implementation, review, and architecture deepening as the six agent mandates?

➡️ Yes. The manager grades each artifact.

---

❓ **Q13** - **Which skills belong in the archive?** Do you accept 19 active skills and six GitHub source snapshots?

➡️ Yes. Include both sets and a manifest.

---

❓ **Q14** - **What counts as done?** Do you accept 74 tests, 12 baseline records, nine review rounds, a wheel that installs offline, and a zip with a SHA-256?

➡️ Yes. All five gates must pass.

---

❓ **Q15** - **What stays out?** Do you accept no network calls, no runtime deps, no snippet execution, and no claim of worldwide novelty?

➡️ Yes. Keep all four out.

## Residual uncertainty

Help text stays incomplete evidence. The bounded literature check cannot prove that no equivalent product exists. The star target remains an aspiration. The certificate verdict compares two hosts; it does not grant permission to run a command.

## Manager acceptance

The frontier is empty. The manager accepted the decisions in this file, froze the CLI behavior, applied the architecture refactor, and recorded `contract_baseline.py verify` as the gate. The user asked for continuous work, so the manager did not pause for a checkpoint.
