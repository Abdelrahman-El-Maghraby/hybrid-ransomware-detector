# Current task handoff

- Status: active.
- Active task: add the remaining manual checks at the base resources to the
  `k8s-verify` runner workflow: shutdown during a scan, content update with a
  test-signed pack (and one signed by an unlisted key), certificate rotation
  (intel leaf, intel CA, untrusted CA, API certificate), then
  `verify-cluster.sh` again. Owner-authorised on 2026-12-07.
- Active agent: Claude (previous agent stopped).
- Branch: `ci/k8s-runner-content-rotation-2026-12-07` from main `ee73522`; no PR yet.
- Changed: `.github/k8s/run.sh` (test rule-pack keys and packs made with
  `tools/rulepack.py` inside the server image; the trusted key set in the test
  overlay; the new steps write evidence files 08 to 11), workflow comment.
- Checks run locally: `bash -n`; overlay render with the key and
  `check_manifests.py`; `tools/rulepack.py` keygen, build, sign, verify (the
  other key is refused).
- Next: dispatch `k8s-verify` on this branch, read the four jobs, record a new
  VERIFICATION_MATRIX section and the docs, open the PR, reset this file to idle.

The 2026-11-30 to 2026-12-07 work is recorded in
[VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md) sections 24 to 35; pull requests
#53 to #71 are merged. 27.5 / B4 (section 28), WM-1 (section 29) and every
finding of [tasks/audit-2026-11-30.md](tasks/audit-2026-11-30.md) are closed
(D11 section 30, E4 section 31). `deploy/kubernetes/verify-cluster.sh` passed on
local kind clusters, one and two nodes, with kindnet and Calico, the content
update, rotation and the manual checks (sections 32 to 34), and with the base
resources (analysis 6 GiB) on GitHub-hosted runners with Calico and Cilium,
local-path and the `csi-driver-host-path` CSI driver (section 35; workflow
`k8s-verify`). Not run: managed clusters, other plugins and CSI drivers.

Start a new authorised task on its task branch, then replace this idle state
with its sanitised technical checkpoint. Follow [AI_WORKFLOW.md](AI_WORKFLOW.md)
for checkpoint fields, public repository privacy rules, takeover procedure and
the reset to idle when the task pull request is merged.

Technical task state only. Update this file on a task branch, never directly on
main.
