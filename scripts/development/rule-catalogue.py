#!/usr/bin/env python3
"""Extract registered rule identities from Go source without building or running Go.

This is a source inventory. Runtime agreement is a Phase 18 verification task.
"""
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
STRING = re.compile(r'"(?:[^"\\]|\\.)*"')


def rows(file, start, stop, raw=False):
    text = (ROOT / file).read_text()
    section = text.split(start, 1)[1].split(stop, 1)[0]
    block = []
    for line in section.splitlines():
        if line.startswith('	{"'):
            if block:
                yield "\n".join(block) if raw else [json.loads(x) for x in STRING.findall("\n".join(block))]
            block = [line]
        elif block:
            if line.startswith("}"):
                break
            block.append(line)
    if block:
        yield "\n".join(block) if raw else [json.loads(x) for x in STRING.findall("\n".join(block))]



def main():
    rules = []
    for fields in rows("internal/infra/catalogue.go", "var otherRules", "// Rules is"):
        rules.append(dict(id=fields[0], check_id=fields[1], provider=fields[2], resource_type=fields[3],
                          title=fields[4], description=fields[5], severities=fields[6].split(), states=fields[7].split(),
                          required_evidence=fields[8], applicability=fields[9], remediation=fields[10],
                          reference=fields[11], limitations=fields[12], version="1", origin="infra"))
    refs = {
        "podSecurityRefs": ["https://kubernetes.io/docs/concepts/security/pod-security-standards/"],
        "serviceAccountRefs": ["https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"],
        "serviceRefs": ["https://kubernetes.io/docs/concepts/services-networking/service/"],
    }
    for block in rows("internal/infra/workload_rules.go", "var workloadRules", "// WorkloadRules", raw=True):
        fields = [json.loads(x) for x in STRING.findall(block)]
        reference = next((v for k, v in refs.items() if k in block), [])
        semantics = re.search(r'(true|false), findings\.(Fail|Warning)', block)
        rules.append(dict(id=fields[0], version=fields[1], title=fields[2], description=fields[3],
                          provider=fields[4], resource_type=fields[5], severities=[fields[6]],
                          required_evidence=fields[7], applicability=fields[8], remediation=fields[9],
                          references=reference, limitations=fields[10], check_id="k8s.workloads",
                          unsafe_value=semantics[1] == "true" if semantics else None,
                          finding_state=semantics[2] if semantics else None, origin="infra"))
    for fields in rows("internal/offline/offline.go", "var rules", "// Rules returns"):
        rules.append(dict(id=fields[0], version=fields[1], provider=fields[2], resource_type="source",
                          title=fields[3], severity=fields[4], required_evidence=fields[5],
                          remediation=fields[6], reference=fields[7], limitations=fields[8],
                          applicability="Selected local files", check_id="offline." + fields[2], origin="offline"))
    for block in rows("internal/cloudposture/posture.go", "var specs", "// Rules", raw=True):
        fields = [json.loads(x) for x in STRING.findall(block)]
        provider, resource, fact = fields[:3]
        expected = re.search(r'",\s*(true|false),', block)
        if not expected:
            raise SystemExit("missing cloud fact expectation")
        rules.append(dict(id="-".join((provider, resource, fact.replace("_", "-"))), version="1",
                          provider=provider, resource_type=resource, required_evidence=fact,
                          title=fact, description="Checks the declared " + fact + " fact.",
                          severity=fields[3], remediation=fields[4], expected=expected[1] == "true",
                          applicability="Normalized offline cloud snapshots",
                          limitations="Declared configuration only; missing facts are unknown.",
                          origin="cloudposture"))
    if len({r["id"] for r in rules}) != len(rules):
        raise SystemExit("duplicate registered rule ID")
    rules.sort(key=lambda r: r["id"])
    counts = {}
    for r in rules:
        counts[r["origin"]] = counts.get(r["origin"], 0) + 1
    protocols = [dict(id=f[0], provider=f[1], title=f[2], required_evidence=f[3], remediation=f[4],
                      reference=f[5], limitations=f[6], version="1", kind="check_descriptor")
                 for f in rows("internal/cli/protocol_rules.go", "var protocolChecks", "func protocolRules")]
    print(json.dumps({"version": 1, "basis": "static registered source definitions",
                      "verification": "NOT_RUN", "counts": counts,
                      "total": len(rules), "rules": rules, "protocol_check_descriptors": protocols}, indent=2))


if __name__ == "__main__":
    main()
