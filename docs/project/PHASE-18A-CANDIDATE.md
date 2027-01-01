# Phase 18A candidate proposal

Classification **IMPLEMENTED_UNVERIFIED**. The proposed candidate is the
current working tree on `phase-10-product-completion`. Its starting and ending
fingerprints are recorded in [the tracker](TRANSFORMATION-TRACKER.md).
The fingerprint algorithm excludes the tracker itself. The proposed commit
must also include the tracker and all reviewed files listed in the
[changed-file inventory](PRODUCT-IMPLEMENTATION-INVENTORY.json).

The frozen historical Phase 9 commit is
`394a5ed5d08f55e4086c91c2d4ebaee20ddfb6a3`. It remains unchanged.
The [source catalogue](IMPLEMENTED-RULE-CATALOGUE.json) records 136 registered
finding rules and 11 separate protocol descriptors. The static inventory
records 30 fuzz declarations and 380 mutation definitions. None of these
counts establishes passing results.

## Scope

The [capability matrix](PRODUCT-CAPABILITY-MATRIX.md) defines the proposed
standalone Linux CLI scope. Native Azure/GCP, expanded AWS, exhaustive
identity and Kubernetes runtime evaluation, additional IaC formats, image
filesystem and provenance verification, additional ecosystems, authenticated
enterprise approvals and additional compliance frameworks remain excluded.
No SaaS, dashboard or autonomous remediation is included.

## Owner decision

Approve or decline creating one local canonical candidate commit containing
the reviewed working tree. No push, tag, publication, hosted dispatch or
qualification is authorized by that approval. Before committing, compare
the source fingerprint and review the full changed-file inventory and patch.
If the tree changes, prepare a new identity and seek approval for it.

After approval, record the resulting full commit SHA and source fingerprint.
Phase 18B execution requires separate authorization and native environments.
Phase 18C requires independent acceptance. Release publication requires a
separate owner decision.

## Owner actions

1. Review the source review, changed-file inventory and proposed patch.
2. Approve or decline one local commit on the existing development branch.
   Approval covers only the recorded tree and excludes push and publication.
3. After the commit, authorize native Phase 18B qualification separately and
   provision both architectures. Arrange independent reviewers, trusted
   publisher enrollment, hardware evidence and the controlled pilot.
4. Decide release authorization only after every mandatory gate has reviewed
   evidence. A changed candidate requires new qualification.
