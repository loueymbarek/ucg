#!/bin/sh
# Example: update a Kubernetes deployment to an exact image digest.
set -eu
image=$1 replicas=$2
export KUBECONFIG="$UCG_CREDENTIAL_FILE"
kubectl set image deployment/payments "payments=$image"
kubectl scale deployment/payments --replicas="$replicas"
kubectl rollout status deployment/payments --timeout=240s
