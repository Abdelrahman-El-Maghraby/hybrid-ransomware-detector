# Current task handoff

- Status: active.
- Active task: run `deploy/kubernetes/verify-cluster.sh` with the base resources
  (analysis 6 GiB) on a disposable GitHub-hosted runner, with Calico and Cilium,
  and with kind's `local-path` and a CSI driver (`csi-driver-host-path`).
  Owner-authorised on 2026-12-07 (the three items left open by sections 32 to 34
  of [VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md)).
- Active agent: Claude (previous agent stopped).
- Branch: `ci/k8s-runner-verify-2026-12-07` from main `5229f70`; no PR yet.
- Work: `.github/workflows/k8s-verify.yml` (matrix CNI x storage, manual
  dispatch or a push to `ci/k8s-runner-verify-*`) and `.github/k8s/run.sh`
  (kind two nodes, the plugin, the storage, images from the revision, test
  secrets on the runner only, `verify-cluster.sh` with control namespace, drift
  and restart tests, then two concurrent 45 MB inert scans and `memory.peak`).
  No change to the manifests or `verify-cluster.sh`.
- Checks run locally: `bash -n` on `run.sh`; `tests/test_ci_workflows.py` and
  `tests/test_kubernetes.py` 146 passed. The runner jobs are the evidence.

Remaining steps, in order:

1. Push; read the four jobs and their evidence artifacts; fix the runner script
   if a job fails for a set-up reason (not a product finding).
2. Record the runs in VERIFICATION_MATRIX (new section), KUBERNETES.md
   (Verify, Storage, Intel assumptions) and the other docs that list what was
   not run.
3. Open the PR; reset this file to idle as the last commit before the merge.

Technical task state only. Update this file on a task branch, never directly on
main.
