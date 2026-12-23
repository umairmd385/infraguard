package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/output"
)

// FlagDoc documents one CLI flag for help output and generated docs.
type FlagDoc struct {
	Name        string
	Required    bool
	Description string
}

// CommandDoc is the single source of truth for CLI help and generated CLI docs.
type CommandDoc struct {
	Name      string
	Synopsis  string
	Summary   string
	Network   string
	Platforms string
	Flags     []FlagDoc
	Examples  []string
}

var commandDocs = []CommandDoc{
	{
		Name:      "init",
		Synopsis:  "infraguard init [--dir DIR] [--domain NAME] [--cluster NAME] [--account ID] [--host NAME] [--scan-domain NAME --cidr PREFIX]",
		Summary:   "Create a private workspace offline: configuration, grants for your approval, read-only collectors and a run.sh that collects and audits. With no target it sets up a check of this machine. It never overwrites a file and contacts nothing.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--dir DIR", Required: false, Description: "Workspace directory. Default ./infraguard-workspace; where the current folder is not safe for one, a folder per project under $HOME/infraguard-workspaces. An existing directory must already be mode 0700."},
			{Name: "--domain NAME", Required: false, Description: "Public host name to assess; repeat or separate with commas. No wildcards."},
			{Name: "--web-domain NAME", Required: false, Description: "Public web or API host: DNS, TLS and HTTP checks without the email checks."},
			{Name: "--private-domain NAME", Required: false, Description: "Host name on a private network. Needs --cidr and an approval."},
			{Name: "--cidr PREFIX", Required: false, Description: "Range that --private-domain names resolve to (private), or the addresses of --scan-domain (all private or all public)."},
			{Name: "--scan-domain NAME", Required: false, Description: "Experimental, linux/amd64 only: scan one web server you may test for exposed files over HTTPS. Needs --cidr and an approval of at most 7 days. For public addresses init prints a DNS TXT record to add. Not with --private-domain."},
			{Name: "--scan-port N", Required: false, Description: "HTTPS port for --scan-domain; repeat or separate with commas, at most 4. Default 443. Ports 80 and 8080 are refused."},
			{Name: "--provider-terms-acknowledged", Required: false, Description: "Needed for a public scan: you state that the terms of whoever hosts the addresses allow this testing."},
			{Name: "--cluster NAME", Required: false, Description: "Kubernetes cluster name, or an EKS cluster ARN. Needs an approval."},
			{Name: "--account ID", Required: false, Description: "12-digit AWS account ID. Needs an approval."},
			{Name: "--host NAME", Required: false, Description: "Name for a check of this machine."},
			{Name: "--this-host", Required: false, Description: "Check this machine, using its host name, along with the other targets."},
			{Name: "--approval-document FILE", Required: false, Description: "Your existing approval. It is copied into the workspace unchanged and hashed."},
			{Name: "--approved-by TEXT", Required: false, Description: "Who approved, for the grant."},
			{Name: "--reference TEXT", Required: false, Description: "Ticket or change reference, for the grant."},
			{Name: "--valid-days N", Required: false, Description: "How long the grant lasts, 1 to 90."},
			{Name: "--dns-resolver ADDR", Required: false, Description: "Resolver for domain checks, IP or IP:port."},
			{Name: "--project NAME", Required: false, Description: "Project name in the configuration. Default derived from the workspace directory name."},
			{Name: "--environment NAME", Required: false, Description: "Environment name in the configuration. Default staging."},
		},
		Examples: []string{
			"infraguard init",
			"infraguard init --domain example.com,api.example.com",
			"infraguard init --cluster prod --approval-document ticket.pdf --approved-by 'A. Lead' --reference CHG-1 --valid-days 30",
			"infraguard init --scan-domain app.example.com --cidr 10.20.0.7/32 --approval-document ticket.pdf --approved-by 'A. Lead' --reference CHG-1 --valid-days 7",
		},
	},
	{
		Name:      "validate",
		Synopsis:  "infraguard validate --config FILE",
		Summary:   "Parse and validate configuration, target scope, grants, and document digests offline without verification queries or target contact.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--config FILE", Required: true, Description: "Path to the YAML assessment configuration file (read safely without following symlinks)."},
		},
		Examples: []string{
			"infraguard validate --config docs/examples/public-baseline.yaml",
		},
	},
	{
		Name:      "plan",
		Synopsis:  "infraguard plan --config FILE",
		Summary:   "Compute effective settings, canonical targets, planned checks, mandatory coverage set, limits, and unresolved runtime blockers.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--config FILE", Required: true, Description: "Path to the YAML assessment configuration file."},
		},
		Examples: []string{
			"infraguard plan --config docs/examples/public-baseline.yaml",
		},
	},
	{
		Name:      "audit",
		Synopsis:  "infraguard audit --config FILE [--no-exceptions]",
		Summary:   "Execute authorized checks under runtime guardrails, write an immutable audit ledger and report.json (plus report.html if configured), and exit according to policy.",
		Network:   "Authorized targets/providers/resolvers only (none for offline repository audits)",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--config FILE", Required: true, Description: "Path to the YAML assessment configuration file."},
			{Name: "--no-exceptions", Required: false, Description: "Apply no finding exceptions, so that every finding counts toward fail_on. The exceptions file is still validated."},
		},
		Examples: []string{
			"infraguard audit --config docs/examples/public-baseline.yaml",
			"infraguard audit --config docs/examples/public-baseline.yaml --no-exceptions",
		},
	},
	{
		Name:      "report",
		Synopsis:  "infraguard report --input FILE --format html|sarif",
		Summary:   "Read a verified JSON report offline, correlate findings per asset with dependency-ordered remediation steps, and render context-escaped HTML, or SARIF 2.1.0, to stdout. SARIF results are about assets, not files: each names its asset as a logical location and carries the placeholder file URI infraguard/<asset kind>/<asset> (escaped), because GitHub code scanning requires one. Accepted findings are marked suppressed; for an incomplete or aborted run the SARIF is still written and reports the run as unsuccessful, but a warning goes to stderr and the exit status is 4, because GitHub code scanning may treat results missing from it as fixed.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--input FILE", Required: true, Description: "Path to a published InfraGuard report.json file (schema v1.0, v1.1, v1.2, v1.3, or v1.4)."},
			{Name: "--format FORMAT", Required: true, Description: "Output format. html or sarif."},
		},
		Examples: []string{
			"infraguard report --input reports/<run_id>/report.json --format html > report.html",
			"infraguard report --input reports/<run_id>/report.json --format sarif > report.sarif",
		},
	},
	{
		Name:      "correlate",
		Synopsis:  "infraguard correlate --reports FILE[,FILE...] [--format text|json]",
		Summary:   "Synthesize cross-layer attack chains, remediation chokepoints, and untrusted prompt-injection warnings across one or more verified JSON reports offline.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--reports LIST", Required: true, Description: "Comma-separated paths to verified report.json files."},
			{Name: "--format FORMAT", Required: false, Description: "Output format: text (default) or json."},
		},
		Examples: []string{
			"infraguard correlate --reports aws/report.json,k8s/report.json,host/report.json",
			"infraguard correlate --reports report1.json,report2.json --format json",
		},
	},
	{
		Name:      "diff",
		Synopsis:  "infraguard diff --previous FILE --current FILE [--format text|json|html]",
		Summary:   "Compare two verified JSON reports offline. Refuses schema downgrades and never reports findings as fixed when the current run is incomplete, aborted, or omitted checks/findings.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--previous FILE", Required: true, Description: "Path to baseline/previous report.json file."},
			{Name: "--current FILE", Required: true, Description: "Path to current report.json file (must not downgrade schema version)."},
			{Name: "--format FORMAT", Required: false, Description: "Output format: text (default), json, or html."},
		},
		Examples: []string{
			"infraguard diff --previous reports/<old>/report.json --current reports/<new>/report.json",
			"infraguard diff --previous old.json --current new.json --format html > diff.html",
		},
	},
	{
		Name:      "history",
		Synopsis:  "infraguard history --dir DIR [--format text|json]",
		Summary:   "Verify and list run directories chronologically from a reports root using immutable ledger inspection.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--dir DIR", Required: true, Description: "Path to the reports output directory holding run subdirectories."},
			{Name: "--format FORMAT", Required: false, Description: "Output format: text (default) or json."},
		},
		Examples: []string{
			"infraguard history --dir ./reports",
			"infraguard history --dir ./reports --format json",
		},
	},
	{
		Name:      "sbom",
		Synopsis:  "infraguard sbom",
		Summary:   "Emit a verified CycloneDX 1.5 JSON software bill of materials and enforce the approved OSI license policy offline.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64, darwin/arm64, windows/amd64",
		Examples: []string{
			"infraguard sbom > infraguard.cdx.json",
		},
	},
	{
		Name:      "anchor",
		Synopsis:  "infraguard anchor --dir DIR --run ID [--verify FILE]",
		Summary:   "Create or verify an external cryptographic audit-ledger anchor receipt (ig-anchor-1) over a verified run directory.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--dir DIR", Required: true, Description: "Path to the reports output directory containing the run subdirectory."},
			{Name: "--run ID", Required: true, Description: "32-character hexadecimal run identifier."},
			{Name: "--verify FILE", Required: false, Description: "Verify the run directory against an externally stored ig-anchor-1 JSON receipt."},
		},
		Examples: []string{
			"infraguard anchor --dir ./reports --run 0123456789abcdef0123456789abcdef > run-anchor.json",
			"infraguard anchor --dir ./reports --run 0123456789abcdef0123456789abcdef --verify run-anchor.json",
		},
	},
	{
		Name:      "doctor",
		Synopsis:  "infraguard doctor",
		Summary:   "Check host kernel/filesystem/sandbox readiness and verify digests of declared scanner binaries without executing any of them; exit status 6 if an enabled scanner is missing or does not match; an optional one, such as nuclei, may be absent.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Examples: []string{
			"infraguard doctor",
		},
	},
	{
		Name:      "version",
		Synopsis:  "infraguard version",
		Summary:   "Print InfraGuard version, commit/build info, target OS/architecture, and report schema version.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64, darwin/arm64, windows/amd64",
		Examples: []string{
			"infraguard version",
		},
	},
	{
		Name:      "discover-script",
		Synopsis:  "infraguard discover-script",
		Summary:   "Print the read-only discovery script, which suggests an init command. InfraGuard runs nothing and writes no file; piped to bash, the script reads your kubectl context, AWS caller identity and host names, and resolves names.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64, darwin/arm64, windows/amd64",
		Examples: []string{
			"infraguard discover-script > discover.sh",
			"infraguard discover-script | bash",
			"infraguard discover-script | bash -s -- --no-resolve",
		},
	},
	{
		Name:      "uninstall",
		Synopsis:  "infraguard uninstall",
		Summary:   "Remove the infraguard binary that is running. Workspaces, reports, audit logs and configuration are kept and listed.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Examples: []string{
			"infraguard uninstall",
		},
	},
	{
		Name:      "help",
		Synopsis:  "infraguard help [COMMAND]",
		Summary:   "Show command overview or detailed help for one command.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64, darwin/arm64, windows/amd64",
		Examples: []string{
			"infraguard help",
			"infraguard help report",
			"infraguard report --help",
		},
	},
}

// Commands returns a copy of the CLI command documentation specifications.
func Commands() []CommandDoc {
	out := make([]CommandDoc, len(commandDocs))
	for i, c := range commandDocs {
		c.Flags = slices.Clone(c.Flags)
		c.Examples = slices.Clone(c.Examples)
		out[i] = c
	}
	return out
}

func findCommandDoc(name string) (CommandDoc, bool) {
	for _, c := range commandDocs {
		if c.Name == name {
			return c, true
		}
	}
	return CommandDoc{}, false
}

func renderHelp(out *output.Sink, topic string) {
	if topic == "" {
		out.Line("%s", usage)
		out.Line("")
		out.Line("Commands:")
		for _, c := range commandDocs {
			out.Line("  %-10s %s", c.Name, c.Summary)
		}
		out.Line("")
		out.Line("Run 'infraguard help <command>' or 'infraguard <command> --help' for command details.")
		return
	}
	c, ok := findCommandDoc(topic)
	if !ok {
		out.Line("%s", usage)
		return
	}
	out.Line("Usage: %s", c.Synopsis)
	out.Line("")
	out.Line("%s", c.Summary)
	out.Line("Network: %s", c.Network)
	out.Line("Platforms: %s", c.Platforms)
	if len(c.Flags) > 0 {
		out.Line("")
		out.Line("Flags:")
		for _, f := range c.Flags {
			req := "optional"
			if f.Required {
				req = "required"
			}
			out.Line("  %-16s (%s) %s", f.Name, req, f.Description)
		}
	}
	if len(c.Examples) > 0 {
		out.Line("")
		out.Line("Examples:")
		for _, ex := range c.Examples {
			out.Line("  %s", ex)
		}
	}
}

// RenderMarkdownDocs formats the CLI command reference as deterministic Markdown.
func RenderMarkdownDocs() string {
	var b strings.Builder
	b.WriteString("# InfraGuard CLI Reference\n\n")
	b.WriteString("Generated from `internal/cli/docs.go`. Run `go run ./tools/clidoc -out docs/CLI-REFERENCE.md` after changing CLI commands or flags.\n\n")
	b.WriteString("## Overview\n\n")
	b.WriteString("| Command | Synopsis | Network | Platforms |\n")
	b.WriteString("|---|---|---|---|\n")
	for _, c := range commandDocs {
		fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s |\n", c.Name, c.Synopsis, c.Network, c.Platforms)
	}
	for _, c := range commandDocs {
		fmt.Fprintf(&b, "\n## `%s`\n\n", c.Name)
		fmt.Fprintf(&b, "%s\n\n", c.Summary)
		fmt.Fprintf(&b, "- **Usage:** `%s`\n", c.Synopsis)
		fmt.Fprintf(&b, "- **Network:** %s\n", c.Network)
		fmt.Fprintf(&b, "- **Platforms:** %s\n", c.Platforms)
		if len(c.Flags) > 0 {
			b.WriteString("\n| Flag | Required | Description |\n")
			b.WriteString("|---|---|---|\n")
			for _, f := range c.Flags {
				req := "No"
				if f.Required {
					req = "Yes"
				}
				fmt.Fprintf(&b, "| `%s` | %s | %s |\n", f.Name, req, f.Description)
			}
		}
		if len(c.Examples) > 0 {
			b.WriteString("\n```sh\n")
			for _, ex := range c.Examples {
				b.WriteString(ex)
				b.WriteByte('\n')
			}
			b.WriteString("```\n")
		}
	}
	b.WriteString("\n## Exit Codes\n\n")
	b.WriteString("- `0`: Complete, coverage sufficient, no unaccepted finding at or above `fail_on`.\n")
	b.WriteString("- `1`: Internal error or required report output could not be written.\n")
	b.WriteString("- `2`: Invalid CLI usage, configuration, or report input.\n")
	b.WriteString("- `3`: Authorization or scope refusal before execution.\n")
	b.WriteString("- `4`: Incomplete or aborted execution (cancellation, expiry, timeout, or runtime block).\n")
	b.WriteString("- `5`: One or more findings not covered by an exception met `fail_on` policy.\n")
	b.WriteString("- `6`: Host platform, environment, or storage prerequisite unmet before execution.\n")
	b.WriteString("- `7`: Complete execution, but coverage fell below `min_conclusive_ratio`.\n")
	return b.String()
}
