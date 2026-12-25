#!/usr/bin/env bash
# Read-only: names the context that `infraguard scan k8s` will read.
exec kubectl config current-context
