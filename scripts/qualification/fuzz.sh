#!/usr/bin/env bash
# All fuzz targets, each for FUZZTIME. The value comes from the environment and
# must be one of the approved durations; it is never evaluated.
set -euo pipefail
case "${FUZZTIME:-}" in
3m | 5m | 10m) ;;
*)
  echo "FUZZTIME must be 3m, 5m or 10m" >&2
  exit 1
  ;;
esac
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
while read -r package target; do
  echo "FUZZ $package $target"
  go test "./internal/$package" -run '^$' -fuzz "^$target\$" -fuzztime "$FUZZTIME"
done <<'TARGETS'
audit FuzzVerify
kubecollect FuzzCollect
awscollect FuzzCollect
findings FuzzDecode
hostname FuzzCanonical
config FuzzParse
config FuzzParseGrants
authz FuzzAllowsName
findings FuzzNewEvidenceVerifies
netguard FuzzJudge
netguard FuzzReadHead
netguard FuzzSignAWS
offline FuzzManifest
offline FuzzSBOM
offline FuzzTerraform
offline FuzzStaticTemplates
netaddr FuzzSpecialUseAgreesWithTheAddressPolicy
netaddr FuzzSpecialUseISATAPIdentifier
checks/dns FuzzParseCAA
checks/email FuzzParseSPF
checks/email FuzzParseDMARC
checks/email FuzzParseDKIM
checks/tls FuzzInspectCertificate
checks/http FuzzParseHTTPHeaders
active FuzzParseScannerOutput
active FuzzNucleiOutput
cloudposture FuzzSnapshot
strictjson FuzzValid
repo FuzzParseGitleaks
passive FuzzParseProviderPages
TARGETS
