# InfraGuard

**A security-first infrastructure assessment framework for DevOps, Cloud, SRE and Security Engineers.**

Discover. Assess. Understand. Remediate.

<details>
<summary>Table of contents</summary>

- [Development status](#development-status)
- [What InfraGuard is](#what-infraguard-is)
- [Why InfraGuard exists](#why-infraguard-exists)
- [How InfraGuard helps you](#how-infraguard-helps-you)
- [When to use InfraGuard](#when-to-use-infraguard)
- [Who should use it](#who-should-use-it)
- [Key features](#key-features)
- [What makes InfraGuard different](#what-makes-infraguard-different-intended)
- [Architecture and assessment workflow](#architecture-and-assessment-workflow)
- [Installation and requirements](#installation-and-requirements)
- [Quick start](#quick-start-current-capabilities)
- [Real-world use case](#real-world-use-case-planned-workflow)
- [Illustrative future assessment output](#illustrative-future-assessment-output)
- [Security and authorization model](#security-and-authorization-model)
- [Development roadmap](#development-roadmap)
- [Current limitations](#current-limitations)
- [Frequently asked questions](#frequently-asked-questions)
- [Contributing](#contributing)
- [Security vulnerability reporting](#security-vulnerability-reporting)
- [License](#license)

</details>

## Development status

**Pre-release — under active development.** Current state: **M0 and M1 (A–E) accepted; M2-0 foundation implemented** (see [M2-FOUNDATION-STATUS](docs/M2-FOUNDATION-STATUS.md)), **M2-A–E implemented and wired** (`audit` registers all 11 native checks across DNS, email, TLS, and HTTP; independent review and Linux `M1-Q` qualification still required before release).

What exists today:

- Strict configuration validation and the `validate`, `plan`, `audit`, `doctor`, `version` commands (`audit` executes the 11 registered native checks across `dns`, `email`, `tls`, and `http` through `netguard` and `engine`).
- Scope and authorization: canonicalisation, grants, and an immutable per-run authorization
  snapshot.
- Guarded native network layer (`netguard`: DNS pinning, single-flight, `Resolve`, destination policy, TLS/HTTP action auditing, version-pinned `HandshakeAt`, trust snapshot, rate budgets).
- Execution supervisor with deadlines, observation-scope grading (`ExpectWithGuard` backed by `Handle.Observed` and `Guard.Population`), coverage accounting, exit codes, and signal handling.
- Secure storage and a hash-chained, tamper-evident audit ledger, plus structured findings, evidence and report-schema v1.2 validation.

What does **not** exist yet: external-scanner execution (M3/M4), cloud/Kubernetes assessment (M7/M8), and completed Linux runtime `M1-Q` qualification of the wired candidate. The capability sections below describe the intended product; anything not listed above as "exists today" is planned, not implemented. See [Development roadmap](#development-roadmap) for what gates what.

## What InfraGuard is

InfraGuard is an Apache-2.0-licensed, modular infrastructure security assessment framework
written in Go, being developed for eventual open-source release. It is being developed to
combine native security assessment capabilities with optional, sandboxed external security
tools, providing a unified, controlled and evidence-driven assessment workflow.

The trust boundary lives in InfraGuard's authorization, audit and storage layers, not in any
one check: an assessment should not be able to run at all unless its scope and authorization
are explicit and verifiable first, and once it runs, the record of what happened (which checks
executed, what evidence was captured, whether the run actually completed) should be
tamper-evident, not just logged.

## Why InfraGuard exists

Modern infrastructure is many interconnected layers — public DNS and domains, APIs and web
applications, load balancers, cloud accounts, Kubernetes clusters, containers, source
repositories, identity systems. A weakness in any one of them can expose an organization to
unauthorized access, data leakage, or compromise, and finding those weaknesses today usually
means running several separate tools with separate configurations and no shared record of what
was actually checked.

InfraGuard starts from explicit authorization and scope rather than assuming permission is
already in place, and aims for a record of what ran that is durable and checkable by
construction — a durable, hash-chained audit ledger designed to detect unauthorized
modification within its documented threat model, not a plain log file. (It cannot detect or
prevent every complete rewrite by an attacker who fully controls the ledger's storage; see
[Security and authorization model](#security-and-authorization-model).)

InfraGuard's intended goal is to help engineers answer practical questions: what's publicly
exposed, are DNS and TLS configured safely, are known vulnerabilities present, are secrets
leaking from a repository, are cloud permissions too broad, are Kubernetes workloads running
privileged — and what should get fixed first.

## How InfraGuard helps you

> Pre-release implementation note: baseline native checks (`dns`, `email`, `tls`, `http`) are implemented and wired into `audit`, alongside configuration validation, authorization, offline planning, host probes, guarded networking, and evidence storage; Linux runtime `M1-Q` qualification and independent review remain open. Cloud, Kubernetes, repository, and external-scanner capabilities below are planned. See [Development status](#development-status).

- **Understand your external attack surface** — public domains/subdomains, exposed ports and
  services, DNS/email/TLS configuration, public APIs, before they become incidents.
- **Identify infrastructure security weaknesses** — unnecessary exposure, missing application
  controls, known vulnerabilities, overly permissive cloud permissions, insecure Kubernetes
  workloads, exposed secrets.
- **Reduce fragmented manual assessment work** — one configuration, one authorization and
  scope model, one execution plan, normalized findings, instead of several tools with several
  configs and output formats to correlate by hand.
- **Prioritize what to fix first** — severity, confidence, supporting evidence and remediation
  guidance per finding, not an undifferentiated list.
- **Track security posture over time** — repeat an assessment after remediation to see what's
  newly introduced, resolved, persistent, or changed.
- **Support security reviews and compliance activity** — structured evidence for what was
  assessed, what was found, and what could not be assessed. InfraGuard does not itself certify
  compliance or guarantee a system is secure.
- **Assess without automatically changing anything** — findings and remediation guidance only;
  engineers remain responsible for reviewing and applying any change.

### Problems it aims to solve

| Problem you face | How InfraGuard intends to help |
|---|---|
| I don't know which assets are publicly exposed | Attack surface discovery |
| I have too many security tools to manage separately | Unified orchestration |
| I don't know which ports should be closed | Authorized network exposure assessment |
| My APIs might have insecure configurations | HTTP and TLS security checks |
| I don't know whether my AWS environment is secure | Read-only cloud security assessment |
| My Kubernetes workloads may have excessive privileges | Kubernetes configuration checks |
| Developers might accidentally commit credentials | Repository secret detection |
| I get too many findings and don't know which matter | Severity, confidence and prioritization |
| I need evidence for a security audit | Structured evidence and audit records |
| I don't know if a fix actually worked | Reassessment and historical comparison |

## When to use InfraGuard

| Scenario | Intended use |
|---|---|
| Before a production release | Review infrastructure exposure and supported security configurations |
| After infrastructure changes | Identify newly introduced security weaknesses or unintended exposure |
| During infrastructure migration | Compare security posture before and after migration |
| During periodic security reviews | Run repeatable, authorized assessments and track unresolved findings |
| During cloud or Kubernetes security reviews | Assess supported IAM, network, workload and cluster configurations using restricted, read-only access |
| After a security incident | Review relevant infrastructure configuration within the supported assessment scope |
| After vulnerability remediation | Repeat relevant checks to verify whether identified weaknesses were resolved |
| Before an internal security audit | Collect structured assessment evidence, and document assessment coverage and limitations |

Native baseline checks (`dns`, `email`, `tls`, `http`) are wired for authorized domains; active exposure, external scanner, cloud, Kubernetes, and repository workflows remain planned. InfraGuard complements existing engineering controls — **it is not** a WAF, SIEM, EDR, intrusion prevention
system, automatic exploitation framework, automatic remediation engine, or compliance
certification authority.

## Who should use it

| Role | Intended benefit |
|---|---|
| DevOps / Platform Engineer | Assess infrastructure exposure and configuration before and after deployments |
| Site Reliability Engineer | Identify security-related reliability risks and unintended public exposure |
| Cloud Engineer | Review IAM, network configuration and cloud resource security |
| Kubernetes Administrator | Identify insecure workloads, excessive RBAC and cluster configuration risks |
| DevSecOps Engineer | Fold repeatable, authorized security assessments into delivery workflows |
| Infrastructure Engineer | Maintain visibility into exposed services and host security posture |
| Security Researcher | Perform controlled assessments with consistent scope and evidence handling |
| Security / Compliance Team | Obtain structured assessment evidence and track remediation over time |

## Key features

### Implemented today

- Strict, fail-closed YAML configuration parsing with no silent coercion.
- Scope canonicalisation and an explicit authorization model separate from configuration — see
  [Security and authorization model](#security-and-authorization-model).
- Offline assessment planning (`plan`), host-compatibility checks (`doctor`), and the
  supervised `audit` runner wired to 11 baseline checks across four modules:
  - **DNS:** `dns.resolution` (mandatory), `dns.zone`, `dns.caa`, `dns.dnssec`
  - **Email:** `email.mx`, `email.spf`, `email.dmarc`, `email.dkim`
  - **TLS:** `tls.certificate` (mandatory), `tls.protocols` (mandatory)
  - **HTTP:** `http.response` (mandatory)
- Guarded native network layer (`netguard`), execution supervisor (`engine`), descriptor-relative
  secure storage with a hash-chained audit ledger (`store`/`audit`), and structured
  findings/evidence/report validation (`findings`).

### Planned

- Independently qualified containment mechanisms for external security tools (`M3-S`/`M4-S`) — an external tool does not inherit the native layer's guarantees merely because both exist.
- Orchestration of optional, sandboxed external scanners (`M3`/`M4`) — see [Candidate external integrations](#candidate-external-integrations).
- AWS, Kubernetes, and Docker/host security assessment modules (`M7`–`M9`).
- Findings correlation, consolidated reporting, actionable remediation playbooks ([REMEDIATION-PLAN](docs/REMEDIATION-PLAN.md)), and historical run comparison (`M5`/`M6`).

### Candidate external integrations

These are candidate integrations under consideration, **not currently supported tools or
guaranteed future integrations**. Each one must satisfy InfraGuard's authorization,
containment, licensing and qualification requirements before adoption — none of that
qualification work has started.

| Security domain | Candidate tools | Status |
|---|---|---|
| Subdomain discovery | Subfinder, Amass | Planned evaluation |
| Internet asset intelligence | Shodan, Censys | Planned evaluation |
| Network discovery | Nmap | Planned evaluation |
| HTTP probing | httpx | Planned evaluation |
| Vulnerability assessment | Nuclei | Planned evaluation |
| Web application security | OWASP ZAP | Planned evaluation |
| Repository secret detection | Gitleaks | Planned evaluation |
| Cloud security | Native AWS modules | Planned |
| Kubernetes security | Native Kubernetes modules | Planned |
| Container and host security | Native assessment modules | Planned |

## What makes InfraGuard different (intended)

| Capability | Typical individual scanner | InfraGuard's intended approach |
|---|---|---|
| Scope enforcement | Tool-specific | Centralized authorization and scope policy |
| Multiple security tools | Run separately | Unified orchestration under one audit trail |
| Evidence | Tool-specific, often raw | Normalized, field-restricted, redacted |
| Network restrictions | Varies by tool | Centralized destination policy for native checks, with independently qualified containment for external tools |
| Audit trail | Varies by tool, if any | Hash-chained, tamper-evident, per-run ledger |
| Assessment completeness | Varies by tool | Explicit execution and coverage states, never silently partial |
| Historical comparison | Usually separate tooling | Planned, built-in |

The goal is not to replace existing scanners, but to make running them controlled, consistent,
auditable, and tied to one findings report an engineer can act on.

**Manual multi-tool workflow:** separate configs per tool → separate executions → separate
output formats → manual correlation → manual prioritization, repeated from scratch next time.

**InfraGuard's intended workflow:** authorized scope → one execution plan → native checks and
optional adapters → evidence validation → consolidated findings → remediation guidance →
reassessment and comparison. (Conceptual comparison, not a measured time/performance benchmark.)

## Architecture and assessment workflow

```mermaid
flowchart TD
    A[Configuration &amp; CLI<br/>validate] --> B[Activity / network<br/>authorization policy]
    B --> C{Explicit grant or<br/>additional proof<br/>required for this<br/>activity + network?}
    C -->|yes| D[Grant + proof<br/>validated]
    C -->|no, baseline public| E[Declared scope<br/>validated]
    D --> F[Authorization Snapshot<br/>immutable per run]
    E --> F
    C -->|validation fails| R[Refuse execution]
    F --> G[Execution Supervisor<br/>M1-D]
    G --> H[Guarded Native Network Layer<br/>M1-C &amp; M2-0]
    H --> I[Native checks<br/>DNS / email / TLS / HTTP<br/>M2-A–E wired]
    G --> J[External Scanner Sandbox Boundary<br/>M3-S/M4-S, planned<br/>independently qualified, not inherited from H]
    J --> M[External adapters<br/>M3/M4, planned]
    G --> N[Evidence validation]
    I --> N
    M --> N
    N --> K[(Secure Storage &amp;<br/>Audit Ledger)]
    K --> L[Findings correlation<br/>&amp; reporting<br/>M5/M6, planned]

    classDef implemented fill:#1b5e20,color:#fff,stroke:#0d3b10
    classDef planned fill:#424242,color:#eee,stroke:#1a1a1a,stroke-dasharray: 4 3
    classDef refused fill:#7f1d1d,color:#fff,stroke:#450a0a
    class A,B,D,E,F,G,H,I,K,N implemented
    class C,J,M,L planned
    class R refused
```

Solid-colored boxes exist today (authorization, supervisor, `netguard`, the 11 wired M2 native checks, evidence validation, storage, and audit ledger); dashed boxes are planned and not yet implemented. The external scanner sandbox is drawn as a separate boundary deliberately: an external tool must not be assumed safe merely because the native guarded network layer exists — its containment requires its own independent qualification.

### Planned assessment coverage

```mermaid
flowchart LR
    subgraph External["External infrastructure assessment"]
        D1[Public DNS &amp; domains]
        D2[WAF / CDN / load balancers]
        D3[API gateways &amp; ingress]
        D4[Applications &amp; APIs]
    end
    subgraph Internal["Separately authorized internal infrastructure assessment"]
        I1[Kubernetes &amp; containers]
        I2[Databases &amp; storage]
        I3[Cloud infrastructure]
        I4[Hosts]
    end
    subgraph Repo["Separately authorized repository assessment"]
        R1[Source repositories<br/>&amp; secret detection]
    end
    External -.->|not a path to| Internal
    External -.->|not a path to| Repo

    classDef planned fill:#424242,color:#eee,stroke:#1a1a1a,stroke-dasharray: 4 3
    class D1,D2,D3,D4,I1,I2,I3,I4,R1 planned
```

Planned product coverage — none of it implemented yet. These are three deliberately separate
assessment categories, each with its own authorization requirements: **external** (what's
visible from outside, no credentials needed), **internal** (AWS, Kubernetes, Docker and host,
requiring their own planned read-only identity and authorization policy), and **repository**
(source code and secret detection, requiring its own repository authorization policy —
distinct from a private-network baseline assessment, not another instance of it). Discovering
what's public does not grant, and is not intended to lead into, internal or repository access.
Full CI/CD pipeline security assessment is not committed to the roadmap; only repository
content and secret detection are.

## Installation and requirements

InfraGuard enforces OS-level file security controls (`openat2` + `renameat2`, Linux kernel 5.6+, and `ext2`/`ext3`/`ext4` for durable `audit` report storage; see [ADR-0009](docs/ADR/0009-platform-support.md)). Pick the path that fits your device:

### Linux (`amd64` / `arm64`, Go 1.27.5)

Install directly with Go (use `@m2/p1-destination-policy` for the M2 build until merged to `main`, or `@latest` after release; puts `infraguard` in `$(go env GOPATH)/bin`):

```bash
go install github.com/umairmd385/infraguard/cmd/infraguard@m2/p1-destination-policy
infraguard doctor
```

Or from a local clone (`scripts/install.sh` installs into `~/.local/bin` and creates `~/.config/infraguard/example.yaml` with `0700`/`0600` permissions; `make install` installs into `$(go env GOPATH)/bin`):

```bash
git clone -b m2/p1-destination-policy https://github.com/umairmd385/infraguard.git
cd infraguard
bash scripts/install.sh
```

### macOS, Windows (WSL2 / Docker), or Linux without Go

- **Windows:** install Ubuntu in **WSL2** (Linux kernel 5.6+ on ext4) and run the Linux Go command above.
- **macOS / any Docker or Podman host:** build and run inside the included container (Go `1.27.5` is bundled inside):

  ```bash
  docker build -t infraguard .
  docker run --rm infraguard doctor
  docker run --rm infraguard validate --config /home/infraguard/.config/infraguard/example.yaml
  ```

  > **Note on `audit` inside containers:** `doctor`, `validate`, and `plan` work on any Linux container host; `audit` requires mounting an `ext4` output directory (on Linux hosts with `ext4`, bind-mount `-v /path/on/ext4:/reports`; on macOS/Windows container overlayfs/tmpfs, `audit` refuses rather than writing reports on an unverified filesystem).

- CI verification status: `ci.yml` and `qualify.yml` run on `ubuntu-24.04` (`amd64`) and `ubuntu-24.04-arm` (`arm64`) with pinned toolchain Go `1.27.5`; local `M1-Q` on the wired M2 candidate remains open.

## Quick start

1. Create a private config directory and copy the starter config (owned by you, `0700` directory, `0600` file, no group/world write bits or symlinks; see [ADR-0012](docs/ADR/0012-trusted-input-directories.md)):

   ```bash
   mkdir -p -m 0700 "$HOME/.config/infraguard"
   install -m 0600 configs/example.yaml "$HOME/.config/infraguard/example.yaml"
   ```

2. Check your host, validate the config, and preview the assessment plan:

   ```bash
   infraguard doctor
   infraguard validate --config "$HOME/.config/infraguard/example.yaml"
   infraguard plan --config "$HOME/.config/infraguard/example.yaml"
   ```

3. Run an authorized assessment (`audit` writes tamper-evident reports to `reporting.output_directory` on an `ext4` filesystem):

   ```bash
   infraguard audit --config "$HOME/.config/infraguard/example.yaml"
   ```

4. For a private network, add an explicit grant rather than a flag — see [configs/private-baseline](configs/private-baseline/) (example values only) and [AUTHORIZATION-MODEL](docs/AUTHORIZATION-MODEL.md). Today only `activity: baseline` can be authorized; `active`, `passive`, `repository`, cloud and Kubernetes activities are planned.

Exit codes: `0` ok, `1` internal error, `2` invalid configuration or usage, `3` authorization not established, `4` incomplete assessment, `5` policy threshold failed (`audit`), `6` host requirement unmet.

## Real-world use case (planned workflow)

Imagine you are a DevOps or Infrastructure Engineer responsible for a production application
running on AWS and Kubernetes, with public-facing domains, APIs, load balancers, containerized
services, databases and several cloud services. You want to know: what's publicly exposed, are
unnecessary ports or services reachable, are DNS/email/TLS configured safely, are known
vulnerabilities present, are cloud IAM permissions too broad, are Kubernetes workloads running
privileged, are secrets exposed in a repository, and what to fix first.

Today, answering that means running several separate tools with separate configs and manually
correlating their output. InfraGuard's intended workflow is:

1. Define the authorized infrastructure scope.
2. Validate the configuration and applicable authorization grants.
3. Generate and review an assessment plan.
4. Execute approved native checks and optional external security tools within enforced
   boundaries.
5. Collect restricted, structured security evidence.
6. Correlate findings and prioritize security risks.
7. Generate actionable reports with remediation guidance.
8. Repeat assessments after remediation and compare security posture over time.

InfraGuard is designed to help engineers identify and understand security weaknesses, not to
automatically exploit vulnerabilities or modify production infrastructure.

**Development note:** steps 1–3 (`validate`, `plan`, and baseline native checks inside `audit`) exist in this branch (`M2-A–E`), while steps 6–8 and external/cloud/Kubernetes modules (`M3`–`M9`) are planned and not yet implemented.

## Illustrative future assessment output

**Partially illustrative — spans implemented M2 and future milestones.** HTTP, TLS, DNS, and email findings come from the wired `M2` baseline checks (`report.json` output), whereas the database-exposure finding (`M4+`), AWS finding (`M7`), and Kubernetes finding (`M8`) come from planned milestones that are not implemented yet.

| Severity | Finding | Confidence | Evidence (illustrative) | Remediation |
|---|---|---|---|---|
| High (context-dependent) | Unexpected public database service exposure | High | Database service reachable from an authorized external assessment location | Restrict network access and review authentication requirements |
| High | Overly permissive AWS IAM policy | High | Unnecessary wildcard permissions identified | Apply least-privilege permissions |
| High | Privileged Kubernetes workload | High | Privileged container configuration observed | Restrict container privileges |
| Medium | Missing HTTP security headers | High | Expected security headers absent | Configure appropriate response headers |
| Medium | Weak TLS configuration | High | Insecure protocol support confirmed | Enforce approved TLS versions |
| Low | Server version disclosure | High | Version information present in response headers | Remove unnecessary version disclosure |

Severity, confidence and evidence depend on actual exposure, asset context and verified
impact — these are illustrative example ratings, not real findings from any system; database,
AWS, and Kubernetes rows illustrate planned post-M2 milestones.

## Security and authorization model

- **Authorization is separate from configuration.** What is currently implemented covers only
  the baseline activity; private networking is not the only condition that will require a
  grant once more activities exist:

  | Assessment activity | Network | Authorization requirement |
  |---|---|---|
  | Baseline (`dns`, `email`, `tls`, `http`) | Public | Declared scope only |
  | Baseline (`dns`, `email`, `tls`, `http`) | Private | Explicit grant |
  | Passive discovery (planned) | Public | Declared scope and applicable provider consent |
  | Active assessment (planned) | Public | Explicit grant and required authorization proof |
  | Active assessment (planned) | Private | Explicit grant and applicable authorization proof |
  | Repository assessment (planned) | — | Explicit repository authorization policy |
  | AWS assessment (planned) | Cloud account | Read-only identity and authorization policy |
  | Kubernetes assessment (planned) | Cluster | Read-only identity and authorization policy |

  Only the two baseline rows above are implemented today ([AUTHORIZATION-MODEL](docs/AUTHORIZATION-MODEL.md)); passive, active, repository, cloud, and Kubernetes execution are planned. A configuration without the authorization it needs refuses to run.
- Every run builds an **immutable authorization snapshot**, baseline runs included.
- The **audit ledger is hash-chained and tamper-evident** within its documented threat model —
  a partial edit after the fact is detectable, and a report only counts as published once its
  matching terminal record is durably written, so a crash or failed write is designed not to
  look like a completed, successful assessment. The ledger is **not** currently cryptographically
  signed or externally anchored; see [LIMITATIONS](docs/LIMITATIONS.md) for exactly what that
  does and doesn't cover.
- **Evidence capture is deliberately narrow**: named fields only, no response bodies, redaction
  applied before anything is persisted. Pattern-based redaction is a second layer and cannot
  guarantee every secret is caught — see [LIMITATIONS](docs/LIMITATIONS.md).
- A valid configuration is not an authorization, and a complete report is never a claim that a
  system is secure.

## Development roadmap

Source of truth: [docs/DEVELOPMENT-ROADMAP.md](docs/DEVELOPMENT-ROADMAP.md).

| Milestone | Deliverable | Status |
|---|---|---|
| M0 | Architecture and security design | Accepted |
| M1-A | CLI, config, redaction, `validate`/`doctor` | Accepted |
| M1-B | Scope, grants, authorization snapshot, `plan` | Accepted |
| M1-E | Secure storage, audit ledger, evidence, report schema | Accepted |
| M1-C | Guarded network layer (DNS, destination policy, pinning, budgets) | Accepted |
| M1-D | Execution supervisor, deadlines, coverage, exit codes, `audit` | Accepted |
| M2-0 | Foundation prerequisites (P1–P11, M2-F0/F0-R1) | P1–P8 accepted; P9–P11/F0 conditionally/design accepted; F0-R1 &amp; WIP remediation awaiting review |
| M1-Q | Integrated qualification across M1-A..D + M2-0 | Deferred until before preview release or operational assessment |
| M2 | Native DNS, email, TLS, HTTP checks (first preview release) | M2-A–E implemented and wired in `internal/cli/wire.go`; awaiting independent review and Linux `M1-Q` |
| M3-S / M3 | Sandbox qualification; passive discovery adapters | M3-S (`internal/sandbox`) and M3 passive adapters (`internal/passive`, `internal/inventory`, `netguard.ProviderGet`, `cli` passive wiring) implemented on branch `m3`; awaiting full Linux CI verification & independent review |
| M4-S / M4 | Active-scan qualification; active and repository adapters | M4-S (`netguard.ActiveEgress`, `sandbox` `/repo` + `/run/egress.sock`) and M4 (`internal/active`, `internal/repo`, control proof, grant activity gating, CLI wiring) implemented on branch `m4-s`; awaiting Linux CI & independent review |
| M5 | Findings correlation, HTML reporting | Implemented on branch `m5` (dependency-ordered per-asset playbooks, offline `html/template` CSP report, `report --input ... --format html`) |
| M6 | Historical comparison | Implemented on branch `m6` (`internal/history`, `diff --previous ... --current ...`, `history --dir ...`; incomplete runs never marked fixed, schema downgrade refused) |
| M7 / M8 / M9 | AWS / Kubernetes / Docker and host assessment | Planned |
| M10 | Release qualification, signing, SBOM, audit anchoring | Planned |

Every gate requires its own independent review before the next milestone starts.

## Current limitations

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) and [docs/M2-FOUNDATION-STATUS.md](docs/M2-FOUNDATION-STATUS.md). Headlines:

- Native M2-A–D checks are wired in [wire.go](internal/cli/wire.go), while independent implementation review and full Linux `M1-Q` qualification remain pending before release.
- The audit chain does not stop a rewrite by someone who can already write the run directory —
  external anchoring is deferred.
- Power loss and real disk exhaustion are not yet qualified; `M1-Q` (full `make test`, full mutation manifest, packet capture, fuzzing, and both Linux architectures) has not run on the current foundation candidate.
- No external-scanner execution capability exists in this build.

## Frequently asked questions

**Is InfraGuard a replacement for Nmap, Nuclei or OWASP ZAP?**
No. InfraGuard aims to provide native security checks and integrate optional external tools
under one authorization, execution and reporting framework.

**Can I use InfraGuard against production infrastructure?**
The planned framework is designed for authorized, controlled assessments with scope and
resource restrictions. The current pre-release version is not production-ready.

**Does InfraGuard automatically exploit vulnerabilities, or automatically fix findings?**
No, to both. Its intended purpose is assessment and evidence collection with remediation
guidance; engineers review and apply any change separately.

**Does InfraGuard require AWS or Kubernetes credentials?**
Not for external public assessments. Planned internal cloud and Kubernetes assessments will
require their own separately authorized, read-only access.

**Does InfraGuard require root access?**
No. On Linux 5.6+ with an `ext4` report directory, `validate`, `plan`, `doctor`, and `audit` run as an ordinary unprivileged user. Future integrations may have their own documented and qualified requirements.

**Can InfraGuard guarantee my infrastructure is secure?**
No. Results are limited to the authorized scope, implemented checks, available evidence and
actual execution coverage.

**Is InfraGuard ready to perform security assessments today?**
Pre-release baseline checks (`dns`, `email`, `tls`, `http`) are implemented and wired into `audit` for Linux `amd64`/`arm64` hosts, while full Linux `M1-Q` qualification and independent review remain open before production use. External scanner, cloud, and Kubernetes assessments remain planned.

## Contributing

InfraGuard is pre-release and its architecture is still being actively reviewed gate by gate
(see the roadmap above). Open an issue to discuss a change before sending a pull request —
each milestone has its own accepted requirements, threat model and acceptance tests, and
changes are expected to fit within them.

## Security vulnerability reporting

See [SECURITY.md](SECURITY.md). InfraGuard is in design/pre-release; there is no released or
supported software yet, and a private reporting channel is not yet enabled. Do not report
vulnerabilities in public issues, and do not include real third-party data or live secrets in
a report.

## License

[Apache-2.0](LICENSE).
