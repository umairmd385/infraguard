# Enabling Nuclei (`active.vuln-check`)

Date: 2026-12-23. Status: built for `linux/amd64` as experimental; see "As built" at the end.
A spike on 2026-12-23 ran the real binary; its
results are below and override the earlier sections where they differ.

## Goal

An authorized `active` run finds known exposures on a web target (an exposed
`.git` or `.env`, an open debug or admin endpoint, a published API description)
by running a reviewed set of Nuclei templates inside the existing sandbox.

Not in scope: fuzzing, DAST, login attempts, out-of-band (OAST) tests, headless,
code or JavaScript templates, ZAP, nmap, subdomain discovery, API schema testing.

## What exists and what is missing

Exists: the grant activity `vuln-check-reviewed`, DNS TXT control proof for
public targets, the sandbox, the egress proxy, the ledger record of each
subprocess, and a JSONL parser. The check is switched off
(`templates_unreviewed`) and the manifest is empty.

Missing or wrong, found by reading the code:

| # | Problem | Effect if Nuclei were simply enabled |
|---|---|---|
| 1 | The parser treats empty output as failure, and every line as a finding | A clean target ends in `ERROR` |
| 2 | The scanner is given an IP address only | A site behind virtual hosting or TLS SNI is not the one tested |
| 3 | No command line is defined; only granted ports are passed to it | Nothing runs |
| 4 | No templates are provided to the sandbox | Nothing runs |
| 5 | No real scanner has ever run in this sandbox; the proxy path is not canary-probed | Unknown failures |

## Design

**Binary.** InfraGuard does not download it. The user installs the official
Nuclei release into `/usr/local/bin`; the manifest pins the SHA-256 of that one
version for `linux/amd64` and `linux/arm64` (candidate: v3.11.1, MIT).
Another version or a modified file gives `SKIPPED`. `doctor` already reports this.

**Templates.** A small set copied from `projectdiscovery/nuclei-templates` (MIT)
into this repository and embedded in the binary, unmodified so their signatures
hold. Each is reviewed against these rules, enforced by a test: `http` only;
`GET` or `HEAD` only; no payloads or wordlists; no out-of-band, redirects or
credentials; fixed paths on the target. At run time they are written to a
private directory, mounted read-only, and their digest is recorded. The first
set is about 15 exposure and misconfiguration templates. Adding one is a code
review.

**Command line**, fixed, never from configuration:

```
-t /input -pt http -duc -ni -dr -dut -nh -pi -p <sandbox loopback proxy>
-H "User-Agent: InfraGuard"
-jsonl -ms -omit-raw -omit-template -nc -rl <grant rate> -c 1 -bs 1 -nmhe
-u <scheme>://<verified IP>:<port> -sni <name> -H "Host: <name>"
```

Ports 80 and 8080 are `http`; every other granted port is `https`.

**Coverage, not silence.** `-ms` also reports templates that did not match. The
parser raises a finding only for a match, and `PASS` needs one result for every
template and target plus at least one request served by the proxy. Anything less
is partial or `ERROR`. A failed request must never count as a non-match.

**Severity** comes from the template; confidence stays `medium`. These findings
cannot be accepted with exceptions, as today.

## Spike results

Nuclei v3.11.1 `linux/amd64` (release zip checksum verified; binary SHA-256
`c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251`) ran inside
the sandbox behind a logging stand-in for the egress proxy, with two
hand-written templates against local test servers.

| Question | Result |
|---|---|
| Runs within the sandbox limits and filter? | Yes: default 512 MiB, read-only root, seccomp. `amd64` only. |
| Honours the proxy environment variables? | **No.** It connects directly, is blocked, reports every template as not matched and exits 0. |
| Works with `-p`? | Yes. HTTPS is a `CONNECT` to the IP address. |
| SNI and `Host` override over HTTPS? | Both reach the server. |
| `Host` override over plain HTTP? | **No.** The proxy receives `GET http://<name>/...`; an address-only proxy refuses it, and Nuclei reports a non-match with **no `error` field**. |
| Does a failed connection look like a non-match? | **Yes.** `matcher-status` is `false`; CONNECT failures add an `error` field. |
| `-dut` | Unsigned templates are skipped and the run fails. Signed upstream templates were not tested. |
| User agent | Imitates a browser by default; `-H "User-Agent: ..."` replaces it. |
| Where it writes | `HOME=/scratch`; a missing ignore-file is logged and harmless. |

Design changes that follow:

1. The sandbox passes the loopback proxy address on the command line (the port
   is chosen inside the sandbox), by replacing a fixed placeholder argument.
2. A result with `error` is "not assessed", never a non-match. The summary line
   "N matches found" counts non-matches too and is ignored.
3. Non-matches alone are not proof: any request the proxy refused or could not
   complete makes the check unfinished, whatever Nuclei printed.
4. Plain HTTP needs the egress proxy to accept the target's own name and dial
   its verified address; until then, HTTP ports on a named target are not
   scanned and are reported as such.
5. Requests inside an HTTPS tunnel are not visible, so "every template sent a
   request" cannot be proven from the proxy.
6. Set an `InfraGuard` user agent.

## Qualification

A CI job downloads the pinned release, checks its digest and runs the sandbox
against local test servers on both architectures: a planted `.env` is found, a
clean server passes, and nothing connects outside the grant.

`docs/M4-S-SANDBOX-DESIGN.md` says active adapters wait for that CI result **and
an independent review**. The review has not happened. Shipping without it is an
owner decision; the recommendation is to label the check experimental until then.

## Order of work

1. Spike: done, see above. Still open: signed upstream templates, `arm64`, and
   the real egress proxy.
2. Template set and its rule test.
3. Invocation, per-name targeting, parser and coverage.
4. Manifest entries, switch the check on, CI job, documentation.

`init` does not write `active` configurations; this stays a hand-written config
until the check has been used.

## As built

Where this differs from the sections above, this is what the code does.

- `-pc 1 -retries 0 -stats -sj` are added. Without `-pc 1` Nuclei opens 25 connections per
  template and exhausts the sandbox's file limit.
- Coverage comes from Nuclei's statistics (no errors, 13 templates, 127 requests, fewer only
  by what a matched stop-at-first-match template may skip), not from the proxy. A result line
  carries only its template's last error.
- A template with several requests prints a line per match, else one line.
- On an address URL the two `.env.{{DN}}`/`{{SD}}` paths are reported on the template's line
  as `stop execution due to unresolved variables`; that one message is not a failure.
- Nuclei opens one silent connection to its proxy first; the sandbox bridge now drops it.
- No plain HTTP is scanned at all: an address target over forwarded HTTP would also exceed
  the guard's 10 HTTP requests per target. The egress proxy is unchanged.
- A CIDR target is scanned only if it is a single address.
- The time budget is checked before anything is sent; default rates are too low.
- `linux/arm64` has no manifest entry. The verification method is `tls-download-only`.
- The CI job runs on amd64 only.
