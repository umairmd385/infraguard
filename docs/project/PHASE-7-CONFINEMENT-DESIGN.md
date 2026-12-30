# Independent Linux confinement design

Status **BLOCKED**. This is a deployment design for review. No enforced mode
or privileged helper is shipped. The application guard remains mandatory.

## Trust and ownership

An administrator provisions a dedicated non-login service identity and a
network namespace before starting InfraGuard. The namespace and its routing,
resolver configuration and packet-filter rules are owned by the administrator.
The service cannot create or modify namespaces, routes or filter rules.
Do not share the namespace with unrelated processes.

The administrator installs a system-level service with
`NetworkNamespacePath=/run/netns/infraguard`, a dedicated `User` and
`Group`, `NoNewPrivileges=yes`, an empty capability bounding set,
`ProtectSystem=strict`, `ProtectHome=yes`, and a writable report directory
only. Bind the approved configuration, binding and credential files read-only.
Use explicit memory, process and CPU limits. Restrict address families to the
ones needed for local IPC, IPv4 and IPv6. Confirm the supported systemd and
kernel versions and actual filesystem visibility before deployment.

## Network policy

Default-deny namespace egress for both address families. Permit only the
administrator-managed resolver on its required DNS transport and the exact
approved endpoint addresses on TCP 443. Permit established return traffic.
Reject all other routes, including link-local and metadata destinations.
Use separate policies for each approved AWS region and Kubernetes endpoint.
Application authorization, TLS hostname validation and pinned credentials
remain mandatory.

Endpoint addresses change. An administrator-controlled process must derive
and review the address set, enforce address-family and destination restrictions,
then atomically replace the filter set. Fail closed on missing or failed
updates. Never allow all internet traffic to accommodate DNS changes. The
application resolver must use the same approved resolver configuration.
DNS responses can change between policy generation and use, so a mismatch
must result in a blocked connection.

Systemd address filtering can provide a second layer where supported. Its
presence in a unit file does not prove that kernel enforcement is active.
The service must never be allowed to assert independent enforcement itself.

## Acceptance procedure

Use isolated local fixtures on native Linux for both architectures. From the
same service identity and namespace, test allowed and denied IPv4 and IPv6
destinations, DNS over UDP and TCP, metadata addresses and child processes.
Change and remove policy while connections are active. Exercise expired
authorization and process cancellation. Capture packets on the namespace
boundary and verify no forbidden packets leave. Test missing namespace,
unsupported kernel features, failed policy updates and restart behavior.

An independent reviewer must verify policy ownership and packet evidence.
Only then design an authenticated startup proof and fail-closed enforced
mode. A namespace path or a user-supplied acknowledgement alone is insufficient.
