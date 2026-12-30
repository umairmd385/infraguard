# Offline Terraform example

From the repository root, with an installed InfraGuard binary, run

```sh
infraguard assess --path examples/phase7/before
infraguard rules explain iac-tf-db-public
infraguard assess --path examples/phase7/after --format sarif
```

The first assessment reports four findings and exits 5. The second reports
no findings for the supported literal checks and exits 0. These declarations
are teaching fixtures and do not form a deployable Terraform module.
No Terraform, credentials or network access is required.

Review the SARIF locally before sharing it. A clean result covers only the
supported checks and does not establish deployed infrastructure security.
