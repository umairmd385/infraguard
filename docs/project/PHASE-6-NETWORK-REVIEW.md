# Phase 6 network confinement review

The current guard restricts destinations and operations in the credential-holding
process. A compromise of that process can bypass application checks. The
`application_only` acknowledgement describes this limitation.

An administrator-managed system service with a dedicated identity and a
separate network namespace or cgroup policy is a candidate deployment model.
The administrator must establish DNS and endpoint egress policy independently,
cover IPv4 and IPv6, prevent privilege escalation and verify actual packet
filtering. Dynamic AWS endpoint addresses require a maintained policy and
fail-closed updates. A user service or an unverified systemd setting alone
cannot establish this boundary.

No privileged helper has been added. No OS-enforced mode is advertised.
The available development host is macOS and cannot run the Linux namespace,
cgroup or packet qualification tests. Before offering enforced mode, establish
an administrator-owned deployment, verify forbidden destinations from the
credential-holding process with controlled local fixtures, and make startup
refuse when the proof is unavailable. Review the trust boundary independently.
