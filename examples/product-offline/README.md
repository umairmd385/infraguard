# Synthetic offline assessment

This demonstration has no cloud credentials, network requests or infrastructure
execution. It creates two sets of local inputs in a new directory. Snapshot
timestamps are set when preparing the demo and expire after 24 hours.

```sh
python3 examples/product-offline/prepare.py "$HOME/infraguard-demo"
infraguard assess --manifest "$HOME/infraguard-demo/before/assessment.json" > "$HOME/infraguard-demo/baseline.json"
infraguard assess --manifest "$HOME/infraguard-demo/after/assessment.json" --baseline "$HOME/infraguard-demo/baseline.json" --format html > "$HOME/infraguard-demo/after.html"
```

The first assessment is designed to produce findings and can exit 5.
Review the HTML and JSON for incomplete coverage and the policy decision.
The comparison labels absent findings resolved only with complete matching
scope. The baseline is unsigned and its authenticity is unverified.

The generator refuses to overwrite an existing directory. Run in a private,
trusted directory on Linux with a kernel supporting the repository's safe-file
requirements. On other platforms the manifest command refuses to run.
These examples have not been executed during the implementation cycle.
