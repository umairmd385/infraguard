# ADR-0005: Strict YAML for input, JSON for output
Status: Accepted at M0 (2026-12-04).

**Decision.** YAML input with unknown keys, duplicate keys, multiple documents,
anchors, aliases and custom tags rejected, and a size cap. JSON reports with a schema
version.

**Alternatives.** TOML: fewer surprises, less familiar for nested infrastructure data.
JSON input: strict but no comments.

**Consequences.** Choose a maintained YAML library at M1. `gopkg.in/yaml.v3` is
archived; evaluate its maintained successor and `goccy/go-yaml` for the rejections
above.

## Evaluation (M1-A-R1, 2026-12-04; resolves M1A-M04)
Same corpus of 24 inputs at the 256 KiB cap, parse only, under a 2 GiB address-space and
60 s limit, one host.

| Library | Worst time / peak memory | Outcome | Maintenance | Licence |
|---|---|---|---|---|
| go.yaml.in/yaml/v3 3.0.6 | 0.13 s / 30 MB | No crash | Upstream: stable, frozen API, security fixes only | MIT and Apache-2.0 |
| go.yaml.in/yaml/v4 4.0.0 | 0.12 s / 59 MB | No crash | Active line; released 2026-11-04 | Apache-2.0 (repository) |
| goccy/go-yaml 1.19.2 | 2.27 s / above 800 MB | **Fatal out of memory** on four deep-nesting inputs | Last push 2026-04-11, 285 open issues | MIT |

**Decision: keep v3.** goccy is rejected for the crash. v4 offers no needed capability yet,
is one month old, and our bare-tag detection depends on parser positions that would need
requalification. Revisit by M1-Q, and sooner if v3 stops receiving security fixes.

**Resource bounds (M1A-H02).** Depth, collection and node checks run after tree
construction. Resource use is bounded by the 256 KiB cap, checked first, and by v3's own
depth limits (10 000 flow and indent levels). Aliases are not expanded when decoding to
nodes. A prohibited second document is parsed before rejection, within the same cap.
Measured on the binary: at most 0.14 s and 42 MB. Residual: an undiscovered parser flaw.
