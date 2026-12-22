# M1-C destination table: sources and findings
Checked 2026-12-07. Status: D-1 to D-4 **approved by the owner 2026-12-07** and implemented at step 1.
The table below records what was found before that change.

## IANA special-purpose registries
Both last updated 2025-10-09:
[IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml),
[IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml).

Compared with SAFETY-CONTRACT: every block marked not globally reachable is already blocked
(IPv4 by listed range; IPv6 by listed range or by being outside `2000::/3`). Multicast is
not in these registries and is blocked separately.

The contract is deliberately stricter than the registry for: `192.0.0.9/32`,
`192.0.0.10/32`, the reachable allocations inside `2001::/23`, and `64:ff9b::/96`.
The last means an IPv6-only host relying on NAT64 cannot reach IPv4-only targets.

## Cloud endpoints
| Address | Use | Confirmed from |
|---|---|---|
| `169.254.169.254` | Metadata: AWS, Google, Azure, Oracle | [AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html), [Google](https://docs.cloud.google.com/compute/docs/metadata/overview), [Azure](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service), [Oracle](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm) |
| `fd00:ec2::254` | AWS metadata, IPv6 | AWS page above |
| `fd20:ce::254` | Google metadata, IPv6-only | Google page above |
| `169.254.170.23` | EKS Pod Identity credentials | [AWS](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-how-it-works.html) |
| `168.63.129.16` | Azure platform address | [Azure](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16) |
| `100.100.100.200` | Alibaba metadata | [Alibaba](https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata) |
| `169.254.170.2` | ECS task endpoint | **Not confirmed**: the page read gives no literal address. Keep blocked |
| `fd00:ec2::23` | EKS Pod Identity, IPv6 | **Not confirmed**: not on the page read. Keep blocked |
| **`fd00:c1::a9fe:a9fe`** | **Oracle metadata, IPv6-only** | Oracle page above. Not blocked when checked; blocked since D-1 |

## Approved changes
Correction to D-4: `authz` already refused transition forms for targets; step 1 keeps that
in the destination table and tests it.

| ID | Proposal | Why |
|---|---|---|
| D-1 | Block `fd00:c1::a9fe:a9fe` on every network and as a resolver | It lies in `fc00::/7`, so a private grant can name it, and `ParseResolver` accepts it. Nothing connects yet |
| D-2 | Leave the AWS VPC resolvers `169.254.169.253` and `fd00:ec2::253` usable as resolvers | They serve DNS, not credentials ([AWS](https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html)) |
| D-3 | Also block `fd00:ec2::253` as a **target** | As it is in `fc00::/7`, a private grant can name it. The IPv4 form is already blocked as link-local |
| D-4 | Refuse IPv4 transition forms for targets, as already done for resolvers | ISATAP can sit under an otherwise allowed prefix and carry a private IPv4 address |

Not checked: AWS time-service addresses (not on the page read) and providers other than
those above. Re-check at each release.
