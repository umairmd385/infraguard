# Hardware durability qualification protocol

Status BLOCKED. No hardware power-loss exercise has been performed.

## Preparation

Use dedicated, disposable hardware and an isolated ext4 test volume. Obtain
approval from the hardware owner before any power interruption. Record the
kernel, mount options, storage controller, cache and power-loss protection,
device model, architecture, commit and binary digest. Keep an independent
copy of expected inputs, hashes and signed anchors on separate storage.

## Exercise

1. Run the supported Linux qualification suite and retain its logs. Confirm
   that all mandatory filesystem and publication tests actually ran.
2. On the disposable volume, exercise report creation and publication at
   documented write, sync, rename and directory-sync boundaries.
3. With the hardware owner, interrupt power at each boundary using the
   approved test procedure. Record the exact interruption and recovery state.
4. Recover the filesystem using the approved storage procedure. Inspect each
   run with the shipped verifier. A partial run must never appear complete.
5. Compare the ledger, input and report digests with the independent records.
   Corrupt copies of evidence and confirm verification refuses them.
6. Restore the previous approved binary using its independently verified digest.
   Check schema compatibility and read the retained reports without modifying them.
7. Repeat on both supported architectures and each supported storage configuration.
   Record failures, repetitions and limitations for independent review.

Process termination tests cover a different failure mode. They cannot establish
power-loss durability. Leave the gate open until the hardware owner and
independent reviewer accept the evidence.
