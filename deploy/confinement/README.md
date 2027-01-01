# Administrator-owned network confinement

Design: [PHASE-7-CONFINEMENT-DESIGN.md](../../docs/project/PHASE-7-CONFINEMENT-DESIGN.md).
**Not deployed and not verified.** InfraGuard ships no enforced mode; installing these files
does not create one. The application guard stays mandatory.

These units cover an audit. Active scanning needs user namespaces, which the unit forbids.

## Install (administrator)

1. Create the non-login user `infraguard`. Install the verified binary in `/usr/local/bin`.
2. Put `config.yaml`, grants, bindings, credentials, `resolv.conf` and `infraguard.nft` in
   `/etc/infraguard`, with root-owned, non-writable configuration directories. Grant the
   service read access to configuration. Credential and key files must be owned by the
   service identity and mode 0600 as InfraGuard requires. Configure the report directory
   as `/var/lib/infraguard` on ext4. Validate ownership and permissions against the
   installed version before starting the unit.
3. Add the site's veth pair and routing to `infraguard-netns.service`, then install both units.
4. After the namespace starts, add only the approved addresses:

       ip netns exec infraguard nft add element inet infraguard resolver4 '{ RESOLVER }'
       ip netns exec infraguard nft add element inet infraguard endpoint4 '{ ADDRESS }'

   Endpoint addresses change. Replace a set atomically with `nft -f`; a stale set blocks the
   connection, which is the intended failure.

## Roll back

`systemctl disable --now infraguard-audit.service infraguard-netns.service`, remove both unit
files, `systemctl daemon-reload`. Keep `/var/lib/infraguard`: it holds the run records.

## Verify on the deployed host

Capture on the host side of the veth pair, outside the namespace and independent of InfraGuard.
Run each probe as the service identity inside the namespace.

| Case | Expected evidence |
|---|---|
| Approved endpoint and resolver, IPv4 and IPv6 | Connection succeeds; packets in capture |
| Any other address or port, DNS to another server, metadata address | `admin prohibited` rejection; rule counter rises; no packet in capture |
| Child process, `HTTP_PROXY` and `HTTPS_PROXY` set | Same rejection |
| Address removed while a connection is open | No further payload packets leave |
| Grant expiry, credential file change | InfraGuard stops the run (application-level, record separately) |
| Policy file missing or invalid | Namespace unit fails; audit unit does not start |
| Service tries `nft flush ruleset` | Permission denied |

Keep the capture, `nft list ruleset` before and after, unit status, journal and run folder.
An independent reviewer must confirm who can change the policy and read the capture.

## Rule test without privileges

`deploy/confinement/test-ruleset.sh` loads the ruleset into a private namespace and checks
allowed and denied IPv4, IPv6, DNS, metadata, child-process and removed-address cases. It
tests the rules only, not a deployment.
