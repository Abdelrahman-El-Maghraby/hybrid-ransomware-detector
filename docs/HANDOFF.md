# Current task handoff

- Status: active.
- Active task: prepare the 4.9.0 release on branch `release/v4.9.0`.
- Active agent: Claude.
- Done on the branch: version 4.9.0 in `engine/config.py`, `pyproject.toml`,
  `docker-compose.yml`, `deploy/backup.sh`, `deploy/restore.sh` and the docs;
  `[Unreleased]` folded into a dated `[4.9.0]` changelog section with upgrade
  notes and known limitations; README "What's new in 4.9"; OPERATIONS 4.8 to
  4.9 upgrade note; RELEASING notes for 4.9.0.
- Pending steps: release pull request with `tests`, `quality` and `docker` green.
- Pending owner approval: merge the pull request, then tag `v4.9.0` directly,
  without a pre-release (RELEASING.md section 5). No tag is pushed by an agent.

The 2026-11-30 to 2026-12-07 work is recorded in
[VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md) sections 24 to 38; pull requests
#53 to #73 are merged. 27.5 / B4 (section 28), WM-1 (section 29) and every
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
