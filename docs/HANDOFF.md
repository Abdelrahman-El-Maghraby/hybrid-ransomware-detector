# Current task handoff

- Status: idle.
- Active task: none.
- Active agent: none.
- Pending steps: none.
- Pending owner approval for an active task: none.

Release 4.9.0 is published (tag `v4.9.0` on `530bb74`, PR #75, release workflow
passed on 2026-12-07). `SHA256SUMS` passed `sigstore verify github` for the tag's
release workflow, and its digests match the digests GitHub records for every
asset; the binaries themselves were not downloaded or run after publishing.
The workflow `rerun-unstarted` re-runs CI runs whose failed jobs no hosted
runner picked up (GitHub's "not acquired" cancellation of macOS jobs); it runs
from the default branch only, so it acts after this pull request is merged.

The 2026-11-30 to 2026-12-07 work is recorded in
[VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md) sections 24 to 38; pull requests
#53 to #75 are merged. 27.5 / B4 (section 28), WM-1 (section 29) and every
finding of [tasks/audit-2026-11-30.md](tasks/audit-2026-11-30.md) are closed
(D11 section 30, E4 section 31). `deploy/kubernetes/verify-cluster.sh` passed on
local kind clusters, one and two nodes, with kindnet and Calico, the content
update, rotation and the manual checks (sections 32 to 34), and with the base
resources (analysis 6 GiB) on GitHub-hosted runners with Calico and Cilium,
local-path and the `csi-driver-host-path` CSI driver, with the content update,
shutdown during a scan and rotation (sections 35 and 36; workflow `k8s-verify`). Not run: managed clusters, other plugins and CSI drivers. The desktop GUI,
the packaged Windows GUI and real-process containment, folder lock, Controlled
Folder Access, Job Object and helper cleanup passed on Linux, Windows and macOS
runners (sections 37 and 38; workflow `desktop-platforms`).

Start a new authorised task on its task branch, then replace this idle state
with its sanitised technical checkpoint. Follow [AI_WORKFLOW.md](AI_WORKFLOW.md)
for checkpoint fields, public repository privacy rules, takeover procedure and
the reset to idle when the task pull request is merged.

Technical task state only. Update this file on a task branch, never directly on
main.
