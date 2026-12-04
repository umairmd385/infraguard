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
