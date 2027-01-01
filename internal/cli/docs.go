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
	Group     string // heading in the overview and the reference
	Short     string // one plain sentence
	Synopsis  string
	Summary   string
	Network   string
	Platforms string
	Flags     []FlagDoc
	Examples  []string
}

var commandDocs = []CommandDoc{
	{
		Name: "vault", Group: "Maintain",
		Short:    "Manage a private persistent encryption vault.",
		Synopsis: "infraguard vault init|rotate|status|retire|recover|open-export --dir DIR [--id ID] [--in FILE --out FILE]",
		Summary:  "Manages keys in an existing private directory. Rotation affects future writes. Retirement disables reads without deleting keys. Open-export writes a private plaintext copy.",
		Network:  "None", Platforms: "Linux",
		Flags: []FlagDoc{
			{Name: "--dir DIR", Required: true, Description: "Existing private vault directory, mode 0700, outside report directories."},
			{Name: "--id ID", Description: "Required for retire and recover."},
			{Name: "--in FILE", Description: "Encrypted assessment export for open-export."},
			{Name: "--out FILE", Description: "New private plaintext output for open-export."},
		},
		Examples: []string{"infraguard vault status --dir ./keys/vault", "infraguard vault rotate --dir ./keys/vault"},
	},
	{
		Name: "policy", Group: "Run a check",
		Short:    "Validate a local assessment policy.",
		Synopsis: "infraguard policy validate --file FILE",
		Summary:  "Validates policy inheritance and exception metadata without assessing resources. Outputs a JSON summary.",
		Network:  "None", Platforms: "Linux",
		Flags:    []FlagDoc{{Name: "--file FILE", Required: true, Description: "Versioned policy file in a trusted directory."}},
		Examples: []string{"infraguard policy validate --file ./policy.json"},
	},
	{
		Name: "compliance", Group: "Read the results",
		Short:    "List technical control mappings.",
		Synopsis: "infraguard compliance [--format text|json]",
		Summary:  "Lists the implemented partial technical mappings. Unlisted controls are unassessed. Mappings do not establish certification.",
		Network:  "None", Platforms: "All",
		Flags:    []FlagDoc{{Name: "--format text|json", Description: "Output format. Defaults to text."}},
		Examples: []string{"infraguard compliance --format json"},
	},
	{
		Name: "assess", Group: "Start here",
		Short:    "Assess local files and explicitly selected infrastructure snapshots.",
		Synopsis: "infraguard assess --path FILE_OR_DIR [--format json|sarif] [--advisories FILE --advisories-sha256 HEX] | --manifest FILE [--format json|html|sarif|markdown|csv|junit|jsonl] [--baseline FILE] | --live-plan FILE --allow-live --seal-vault DIR --out FILE",
		Summary:  "Reads selected local files without executing them. A manifest combines local file and bound snapshot assessments on Linux. Live plans require explicit opt-in, independently authorized targets and encrypted output. Coverage is bounded and skipped unsafe inputs can make the result incomplete. Exit 4 means incomplete and exit 5 means findings or policy violations were detected.",
		Network:  "None unless an authorized live plan is explicitly requested", Platforms: "Linux and macOS for file paths; Linux for manifests and live plans",
		Flags: []FlagDoc{
			{Name: "--path FILE_OR_DIR", Description: "Local file or directory to assess. Choose either --path or --manifest."},
			{Name: "--manifest FILE", Description: "Linux-only local assessment manifest."},
			{Name: "--live-plan FILE", Description: "Versioned plan of separately authorized configurations."},
			{Name: "--allow-live", Description: "Explicitly permit collection for the selected live plan."},
			{Name: "--seal-vault DIR", Description: "Encrypt JSON output using this private vault."},
			{Name: "--out FILE", Description: "New encrypted output file outside the vault."},
			{Name: "--format json|html|sarif|markdown|csv|junit|jsonl", Description: "Output format. Defaults to json. Path assessments support json and sarif."},
			{Name: "--baseline FILE", Description: "Compare a manifest assessment with a previous unsigned JSON result. Comparison does not change policy decisions."},
			{Name: "--workers N", Description: "Manifest source workers from 1 to 4. Defaults to 2."},
			{Name: "--advisories FILE", Description: "Offline Go advisory database. Requires its independently verified SHA-256."},
			{Name: "--advisories-sha256 HEX", Description: "Expected SHA-256 of the advisory database."},
		},
		Examples: []string{"infraguard assess --path ./manifests --format sarif", "infraguard assess --manifest ./assessment.json --format html"},
	},
	{
		Name: "rules", Group: "Read the results",
		Short:    "List and explain the versioned infrastructure rules.",
		Synopsis: "infraguard rules [explain ID | --provider NAME] [--format text|json]",
		Summary:  "Lists infrastructure and offline rules plus check-level descriptors for DNS, email, TLS and HTTP. Protocol check descriptors can emit multiple finding keys and severities. Explain shows evidence, applicability, remediation and limitations.",
		Network:  "None", Platforms: "All",
		Flags: []FlagDoc{
			{Name: "--provider NAME", Description: "Filter by aws, azure, gcp, kubernetes, host, dockerfile, terraform, compose, cloudformation, arm, oci, kustomize, secrets, dependencies, dns, email, tls or http."},
			{Name: "--format text|json", Description: "Output format. Defaults to text."},
		},
		Examples: []string{"infraguard rules --provider aws", "infraguard rules explain vpc-open-admin-port"},
	},
	{
		Name:      "init",
		Group:     "Start here",
		Short:     "Create a ready-to-run workspace for what you want to check.",
		Synopsis:  "infraguard init [--dir DIR] [--domain NAME] [--cluster NAME] [--account ID] [--host NAME] [--scan-domain NAME --cidr PREFIX]",
		Summary:   "Writes a private folder with the configuration, a draft approval (grants.yaml) where one is needed, read-only collector scripts and run.sh. Then run that run.sh. With no target it checks this machine. It contacts nothing and never overwrites a file. Targets cannot be added later: run init again with a new --dir.",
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
		Name:      "scan",
		Group:     "Start here",
		Short:     "Check a cluster, AWS account or host, with no configuration.",
		Synopsis:  "infraguard scan k8s|aws|host... [--allow-live-collection --unsafe-legacy-collection --context NAME --account ID --host NAME | --snapshot FILE] [--fail-on SEVERITY] [--all] [--out DIR] [--format text|json] [--show-script KIND]",
		Summary:   "Judges infrastructure snapshots and prints findings and coverage. Live collection requires --allow-live-collection, --unsafe-legacy-collection and an explicit target for each kind. Kubernetes uses the named context, AWS checks the caller account before reading posture, and host checks the local machine. The collectors use your credentials outside the network guard. This command records no approval and its reports are unverified; use audit for recorded authorization. With --snapshot it reads a local file and starts no collector. --out saves JSON, HTML and SARIF. --format json prints reports to standard output. --all shows all findings. Ctrl-C cancels collection.",
		Network:   "Live compatibility mode runs kubectl and aws outside the network guard",
		Platforms: "linux/amd64, linux/arm64, darwin/arm64, windows/amd64",
		Flags: []FlagDoc{
			{Name: "--allow-live-collection", Required: false, Description: "Confirm you are authorized to collect from every named live target. Required for live collection."},
			{Name: "--unsafe-legacy-collection", Required: false, Description: "Acknowledge that local tools run outside the network guard without a recorded grant. Required for live collection."},
			{Name: "--context NAME", Required: false, Description: "Explicit kubectl context to read. Required for live k8s."},
			{Name: "--account ID", Required: false, Description: "Authorized 12-digit AWS account. Required for live aws."},
			{Name: "--host NAME", Required: false, Description: "Local machine name. Required for live host."},
			{Name: "--snapshot FILE", Required: false, Description: "Judge this collected snapshot, at most 16 MiB, instead of collecting. One kind only."},
			{Name: "--fail-on SEVERITY", Required: false, Description: "critical, high, medium, low, info or never. Default high."},
			{Name: "--all", Required: false, Description: "Show every finding by problem, with its objects and fix, instead of the short view."},
			{Name: "--out DIR", Required: false, Description: "Save each report as <kind>-<target>-<UTC time>.json, .html and .sarif. The directory is created with mode 0700 and the files with 0600; an existing file is never overwritten. The scan also says what is new, fixed or could not be checked since the last report of the same target saved there; that file is not verified, and the comparison does not change the exit status. diff, report and correlate refuse files in a directory other users can write to (chmod go-w fixes it)."},
			{Name: "--format FORMAT", Required: false, Description: "text or json. json prints an array of reports to standard output and everything else to standard error. Default text."},
			{Name: "--show-script KIND", Required: false, Description: "Print the collector script for k8s, aws or host, and do nothing else."},
		},
		Examples: []string{
			"infraguard scan k8s --allow-live-collection --unsafe-legacy-collection --context production",
			"infraguard scan k8s aws --allow-live-collection --unsafe-legacy-collection --context production --account 123456789012",
			"infraguard scan k8s --allow-live-collection --unsafe-legacy-collection --context production --out reports",
			"infraguard scan host --snapshot host.json --fail-on medium --all",
			"infraguard scan --show-script k8s",
		},
	},
	{
		Name:      "discover-script",
		Group:     "Start here",
		Short:     "Print a script that suggests your init command.",
		Synopsis:  "infraguard discover-script",
		Summary:   "Prints a read-only script; InfraGuard itself runs nothing. Piped to bash, it reads your current kubectl context, AWS identity and host names, resolves names, and prints an init command for you to review.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64, darwin/arm64, windows/amd64",
		Examples: []string{
			"infraguard discover-script > discover.sh",
			"infraguard discover-script | bash",
			"infraguard discover-script | bash -s -- --no-resolve",
		},
	},
	{
		Name:      "doctor",
		Group:     "Start here",
		Short:     "Check that this machine can run InfraGuard.",
		Synopsis:  "infraguard doctor",
		Summary:   "Run it after installing, or when a command says a prerequisite is unmet. It checks the Linux kernel and filesystem features and any external scanner, without running one. Exit status 6 means something needed is missing. An optional scanner, such as nuclei, may be absent.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Examples: []string{
			"infraguard doctor",
		},
	},
	{
		Name:      "validate",
		Group:     "Run a check",
		Short:     "Check that a configuration and its approval are accepted.",
		Synopsis:  "infraguard validate --config FILE",
		Summary:   "Use it after editing a file. Reads the configuration, targets, grant and approval document and reports the first problem. Contacts nothing.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--config FILE", Required: true, Description: "Path to the YAML assessment configuration file (read safely without following symlinks)."},
		},
		Examples: []string{
			"infraguard validate --config baseline.yaml      # inside a workspace made with --domain",
		},
	},
	{
		Name:      "plan",
		Group:     "Run a check",
		Short:     "Show exactly what an audit would check, without running it.",
		Synopsis:  "infraguard plan --config FILE",
		Summary:   "Use it before an audit. Lists the targets, the checks, which of them must be conclusive, and the rate and time limits. Contacts nothing.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--config FILE", Required: true, Description: "Path to the YAML assessment configuration file."},
		},
		Examples: []string{
			"infraguard plan --config host.yaml              # inside a workspace made by plain 'init'",
		},
	},
	{
		Name:      "audit",
		Group:     "Run a check",
		Short:     "Run the checks and write the report.",
		Synopsis:  "infraguard audit --config FILE [--no-exceptions]",
		Summary:   "Contacts only the targets you declared (or their provider). Writes report.json, report.html if configured, and an audit log, then exits with a status you can use in CI. Cloud, Kubernetes and host audits read a snapshot file, so run the collector first; run.sh does both.",
		Network:   "Authorized targets/providers/resolvers only (none for offline repository audits)",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--config FILE", Required: true, Description: "Path to the YAML assessment configuration file."},
			{Name: "--no-exceptions", Required: false, Description: "Apply no finding exceptions, so that every finding counts toward fail_on. The exceptions file is still validated."},
		},
		Examples: []string{
			"infraguard audit --config baseline.yaml",
			"infraguard audit --config baseline.yaml --no-exceptions",
		},
	},
	{
		Name: "protect", Group: "Read the results",
		Short:    "Encrypt, decrypt or redact a bounded export.",
		Synopsis: "infraguard protect seal|open|redact --kind snapshot|evidence|stored|ledger --in FILE --out FILE [--key FILE | --vault DIR] [--field POINTER]",
		Summary:  "Seal and open require a private hex key file in a separate directory. Open can also use a vault for stored files and ledgers. Open with --kind stored decrypts a file a run encrypted, read from its run folder. Redact creates a non-authoritative JSON copy with classified fields and selected pointers masked. Review the output for remaining sensitive data. Outputs are private and never overwritten.",
		Network:  "None", Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--kind KIND", Required: true, Description: "snapshot or evidence, authenticated with the export. For open only, stored decrypts a run file and ledger exports confidential audit events."},
			{Name: "--in FILE", Required: true, Description: "Input file, up to 64 MiB."},
			{Name: "--out FILE", Required: true, Description: "New output file in an existing private directory."},
			{Name: "--key FILE", Description: "Private file containing a 64-character hex key for seal or open."},
			{Name: "--vault DIR", Description: "Private vault for opening stored files or ledgers. Choose this or --key."},
			{Name: "--field POINTER", Description: "For redact only. Repeat for additional JSON pointers to mask."},
		},
		Examples: []string{
			"infraguard protect seal --kind snapshot --in snapshot.json --out exports/snapshot.igp --key keys/export.hex",
			"infraguard protect open --kind snapshot --in exports/snapshot.igp --out recovered/snapshot.json --key keys/export.hex",
			"infraguard protect redact --kind snapshot --in snapshot.json --out exports/redacted.json --field /metadata/target",
		},
	},
	{
		Name:      "report",
		Group:     "Read the results",
		Short:     "Turn a report.json into HTML or SARIF.",
		Synopsis:  "infraguard report --input FILE --format html|sarif",
		Summary:   "Prints to standard output, so redirect it to a file. HTML adds related findings and the order to fix them. SARIF 2.1.0 is for code-scanning tools: results name assets, not files, under a placeholder path infraguard/<asset kind>/<asset>. Accepted findings are marked suppressed. For an incomplete run the output is still written, but a warning is printed and the exit status is 4, because a missing result may look fixed. A report in its run folder must match the run's audit log, or it is refused; any other copy is accepted and labelled as unverified input.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--decrypt-key FILE", Description: "Private key file for confidential runs. One key is used for all inputs."},
			{Name: "--decrypt-vault DIR", Description: "Private vault for active and historical keys. Choose this or --decrypt-key."},
			{Name: "--input FILE", Required: true, Description: "Path to an InfraGuard report.json file (schema v1.0, v1.1, v1.2, v1.3, v1.4, v1.5, v1.6, v1.7, v1.8, or v1.9)."},
			{Name: "--format FORMAT", Required: true, Description: "Output format. html or sarif."},
		},
		Examples: []string{
			"infraguard report --input reports/<run_id>/report.json --format html > report.html",
			"infraguard report --input reports/<run_id>/report.json --format sarif > report.sarif",
		},
	},
	{
		Name:      "diff",
		Group:     "Read the results",
		Short:     "Compare two runs: what is new, fixed or unknown.",
		Synopsis:  "infraguard diff --previous FILE --current FILE [--format text|json|html]",
		Summary:   "Use it after fixing something. A finding is called fixed only when the newer run really checked it again. If the run was incomplete, or read fewer AWS regions, it is shown as indeterminate. Exit status 5 means new or returned problems, 4 means the comparison is incomplete. A report in its run folder must match the run's audit log, or it is refused; any other copy is labelled as unverified input.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--decrypt-key FILE", Description: "Private key file for confidential runs. One key is used for all inputs."},
			{Name: "--decrypt-vault DIR", Description: "Private vault for active and historical keys. Choose this or --decrypt-key."},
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
		Group:     "Read the results",
		Short:     "List past runs in a reports folder.",
		Synopsis:  "infraguard history --dir DIR [--format text|json]",
		Summary:   "Verifies each run's audit log and lists the runs oldest first. Exit status 4 means at least one run is UNVERIFIED.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--decrypt-key FILE", Description: "Private key file for confidential runs. One key is used for all inputs."},
			{Name: "--decrypt-vault DIR", Description: "Private vault for active and historical keys. Choose this or --decrypt-key."},
			{Name: "--dir DIR", Required: true, Description: "Path to the reports output directory holding run subdirectories."},
			{Name: "--format FORMAT", Required: false, Description: "Output format: text (default) or json."},
		},
		Examples: []string{
			"infraguard history --dir ./reports",
			"infraguard history --dir ./reports --format json",
		},
	},
	{
		Name:      "correlate",
		Group:     "Read the results",
		Short:     "Connect findings across several reports.",
		Synopsis:  "infraguard correlate --reports FILE[,FILE...] [--format text|json]",
		Summary:   "Give it the reports of different layers (cloud, cluster, host). It lists chains of findings that may combine into one attack, the fix that breaks the most chains, and text in findings that looks like instructions aimed at an AI assistant. A chain marked Possible has not been verified. If an input report is incomplete or has insufficient coverage, it is named in the output and the exit status is 4.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--decrypt-key FILE", Description: "Private key file for confidential runs. One key is used for all inputs."},
			{Name: "--decrypt-vault DIR", Description: "Private vault for active and historical keys. Choose this or --decrypt-key."},
			{Name: "--reports LIST", Required: true, Description: "Comma-separated paths to report.json files. One in its run folder must match the audit log; any other is labelled as unverified input."},
			{Name: "--format FORMAT", Required: false, Description: "Output format: text (default) or json."},
		},
		Examples: []string{
			"infraguard correlate --reports aws/report.json,k8s/report.json,host/report.json",
			"infraguard correlate --reports report1.json,report2.json --format json",
		},
	},
	{
		Name:      "anchor",
		Group:     "Prove and audit",
		Short:     "Save a receipt that shows later whether a run was altered.",
		Synopsis:  "infraguard anchor --dir DIR --run ID [--sign-key FILE | --verify FILE [--trusted-key FILE]]",
		Summary:   "Prints a receipt of a run's audit log. Keep it somewhere else. Sign it with a private key and verify it against an independently trusted public key to authenticate the signer.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Flags: []FlagDoc{
			{Name: "--decrypt-key FILE", Description: "Private key file for confidential runs. One key is used for all inputs."},
			{Name: "--decrypt-vault DIR", Description: "Private vault for active and historical keys. Choose this or --decrypt-key."},
			{Name: "--dir DIR", Required: true, Description: "Path to the reports output directory containing the run subdirectory."},
			{Name: "--run ID", Required: true, Description: "32-character hexadecimal run identifier."},
			{Name: "--verify FILE", Required: false, Description: "Verify the run directory against an externally stored ig-anchor-1 JSON receipt."},
			{Name: "--sign-key FILE", Required: false, Description: "Sign a new receipt using a private Ed25519 key in hex. The file must be owned by you and accessible only to you."},
			{Name: "--trusted-key FILE", Required: false, Description: "With --verify, require a signature from this independently trusted hex-encoded Ed25519 public key."},
		},
		Examples: []string{
			"infraguard anchor --dir ./reports --run 0123456789abcdef0123456789abcdef > run-anchor.json",
			"infraguard anchor --dir ./reports --run 0123456789abcdef0123456789abcdef --verify run-anchor.json",
		},
	},
	{
		Name:      "sbom",
		Group:     "Prove and audit",
		Short:     "List the software inside this binary.",
		Synopsis:  "infraguard sbom",
		Summary:   "Prints a CycloneDX 1.5 software bill of materials, after checking every licence against the allowed list.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64, darwin/arm64, windows/amd64",
		Examples: []string{
			"infraguard sbom > infraguard.cdx.json",
		},
	},
	{
		Name:      "completion",
		Group:     "Maintain",
		Short:     "Set up tab completion.",
		Synopsis:  "infraguard completion bash|zsh|fish",
		Summary:   "Prints a completion script for your shell and writes no file: redirect it where your shell loads completions, or source it.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64, darwin/arm64, windows/amd64",
		Examples: []string{
			"mkdir -p ~/.local/share/bash-completion/completions && infraguard completion bash > ~/.local/share/bash-completion/completions/infraguard",
			"source <(infraguard completion zsh)      # add to ~/.zshrc after compinit",
			"mkdir -p ~/.config/fish/completions && infraguard completion fish > ~/.config/fish/completions/infraguard.fish",
		},
	},
	{
		Name:      "uninstall",
		Group:     "Maintain",
		Short:     "Remove InfraGuard, keeping your reports.",
		Synopsis:  "infraguard uninstall",
		Summary:   "Removes the infraguard binary that is running. Workspaces, reports, audit logs and configuration are kept and listed.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64",
		Examples: []string{
			"infraguard uninstall",
		},
	},
	{
		Name:      "version",
		Group:     "Maintain",
		Short:     "Show the version.",
		Synopsis:  "infraguard version",
		Summary:   "Prints the version, build revision and platform.",
		Network:   "None",
		Platforms: "linux/amd64, linux/arm64, darwin/arm64, windows/amd64",
		Examples: []string{
			"infraguard version",
		},
	},
	{
		Name:      "help",
		Group:     "Maintain",
		Short:     "Show this overview, or help for one command.",
		Synopsis:  "infraguard help [COMMAND]",
		Summary:   "Run infraguard help COMMAND, or add --help to a command.",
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
	c, ok := findCommandDoc(topic)
	if !ok {
		out.Line("InfraGuard checks infrastructure you are authorized to assess. It changes nothing on your targets.")
		out.Line("")
		out.Line("Usage: infraguard COMMAND [flags]")
		group := ""
		for _, c := range commandDocs {
			if c.Group != group {
				group = c.Group
				out.Line("")
				out.Line("%s", group)
			}
			out.Line("  %-16s %s", c.Name, c.Short)
		}
		out.Line("")
		out.Line("A first run, checking this machine:")
		out.Line("  infraguard init")
		out.Line("  ./infraguard-workspace/run.sh    # init prints the exact path")
		out.Line("")
		out.Line("Details for one command: infraguard help COMMAND")
		out.Line("Guide: %s", guideURL)
		return
	}
	out.Line("%s", c.Short)
	out.Line("")
	out.Line("Usage: %s", c.Synopsis)
	out.Line("")
	out.Line("%s", c.Summary)
	if len(c.Examples) > 0 {
		out.Line("")
		out.Line("Examples:")
		for _, ex := range c.Examples {
			out.Line("  %s", ex)
		}
	}
	if len(c.Flags) > 0 {
		out.Line("")
		out.Line("Flags:")
		for _, f := range c.Flags {
			req := ""
			if f.Required {
				req = " (required)"
			}
			out.Line("  %s%s", f.Name, req)
			out.Line("      %s", f.Description)
		}
	}
	out.Line("")
	out.Line("Network: %s", c.Network)
	out.Line("Platforms: %s", c.Platforms)
}

const guideURL = "https://github.com/umairmd385/infraguard/tree/main/docs/guide"

// RenderMarkdownDocs formats the CLI command reference as deterministic Markdown.
func RenderMarkdownDocs() string {
	var b strings.Builder
	b.WriteString("# InfraGuard CLI Reference\n\n")
	b.WriteString("Generated from `internal/cli/docs.go`. Run `go run ./tools/clidoc -out docs/reference/CLI-REFERENCE.md` after changing CLI commands or flags.\n\n")
	b.WriteString("For a task-by-task introduction, start with the [user guide](../guide/getting-started.md).\n\n## Overview\n\n")
	b.WriteString("| Command | What it does | Group |\n")
	b.WriteString("|---|---|---|\n")
	for _, c := range commandDocs {
		fmt.Fprintf(&b, "| [`%s`](#%s) | %s | %s |\n", c.Name, c.Name, c.Short, c.Group)
	}
	for _, c := range commandDocs {
		fmt.Fprintf(&b, "\n## `%s`\n\n", c.Name)
		fmt.Fprintf(&b, "**%s**\n\n%s\n\n", c.Short, strings.ReplaceAll(strings.ReplaceAll(c.Summary, "<", "&lt;"), ">", "&gt;"))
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
