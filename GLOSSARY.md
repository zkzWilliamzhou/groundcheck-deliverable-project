# Glossary

Terms used in the code, the docs, and the architecture review. Kept small on purpose.

| Term | Meaning |
|---|---|
| Snippet | One line of untrusted shell text supplied by a user, README, or LLM answer. |
| Grounding | Evidence that a token in a snippet matches the interface of a binary installed on a specific host. |
| Capability | The flags, subcommands, and version observed from one installed binary. |
| Probe | A bounded, read-only introspection call that produces a capability. It never uses tokens from the snippet. |
| Pipeline | The deep module that turns snippets into commands, capabilities, analysis, and a certificate through one interface. |
| Certificate | A portable JSON record of snippets, capabilities, coverage, and a canonical fingerprint. |
| Coverage | The count of checks that produced evidence versus checks that could not. Missing evidence is reported. |
| Verdict | The comparison between a certificate and a newly computed local certificate. |
| Seam | The narrow interface where a test double replaces a real effect, such as the probe runner. |
| Adapter | A concrete thing that satisfies an interface at a seam. |
| Depth | Leverage at the interface: behaviour a caller gets per unit of interface they learn. |
| Locality | Change, bugs, knowledge, and verification concentrate in one module. |
| Leverage | What callers get from depth: one implementation pays back across N call sites and M tests. |
| Deletion test | Would removing a module concentrate complexity or just move it? A shallow module only moves it. |
| Never-execute contract | The untrusted snippet is never passed to a shell, interpreter, or subprocess argument. |
