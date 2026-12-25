# Registered deployment commands

Add one entry per project and environment to `commands` in `gateway.json`. The program
gets the production password in the file named by `UCG_CREDENTIAL_FILE`. That file is
deleted when the program ends.

```json
{
  "project": "payments",
  "environment": "production",
  "artifact": "image",
  "repository": "registry.example.tn/payments",
  "argv": ["/opt/ucg/deploy-kubernetes.sh", "{artifact}", "{param.replicas}"],
  "params": {"replicas": "[1-9]"},
  "credential": "kubeconfig",
  "timeout_seconds": 300
}
```

The password comes from your vault: see [docs/vault.md](../../docs/vault.md). For a test it can be the file
`secrets/kubeconfig` next to `gateway.json`, readable only by the gateway's user (`chmod 600`). `deploy-kubernetes.sh` is an example. It has not been
tested against a real cluster.

The gateway gives a script a read-only copy of the artifact. Use `install -m 644 "$1" <target>`, not
`cp`: a plain `cp` keeps the file read-only, and the next deployment cannot replace it.
