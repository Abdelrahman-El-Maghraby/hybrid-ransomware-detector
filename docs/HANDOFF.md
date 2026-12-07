# Current task handoff

- Status: active.
- Active task: desktop platform checks (D2/D3 areas, VERIFICATION_MATRIX section 2
  rows marked pending): the GUI on a real display on Linux, Windows and macOS,
  the packaged Windows GUI, and the real-process containment, folder lock,
  Controlled Folder Access, worker limits and helper cleanup on disposable
  GitHub-hosted runners; the GUI on this Mac's display as well. Owner-authorised
  on 2026-12-07.
- Active agent: Claude (previous agent stopped).
- Branch: `ci/desktop-platform-checks-2026-12-07` from main `93c6295`; no PR yet.
- Changed: `.github/workflows/desktop-platforms.yml`, `.github/desktop/gui_tour.py`,
  `.github/desktop/windows_cfa.py`; two real-process tests in
  `tests/test_containment.py` (a suspended writer stops writing and resumes, all
  platforms; icacls lock denies writes until unlocked, Windows).
- Decision: `network_off` is not run for real on a runner (it would cut the
  runner off); its commands stay covered by unit tests.
- Checks run locally: `tests/test_containment.py` 30 passed, 2 skipped (Windows
  only); ruff; workflow YAML; `tests/test_ci_workflows.py`.
- Next: push, read the seven jobs, run the GUI tour on this Mac, record the
  results (VERIFICATION_MATRIX section 2 and a new section), open the PR, reset
  this file to idle.

The 2026-11-30 to 2026-12-07 work is recorded in
[VERIFICATION_MATRIX.md](VERIFICATION_MATRIX.md) sections 24 to 36; pull requests
#53 to #72 are merged. 27.5 / B4 (section 28), WM-1 (section 29) and every
finding of [tasks/audit-2026-11-30.md](tasks/audit-2026-11-30.md) are closed
(D11 section 30, E4 section 31). `deploy/kubernetes/verify-cluster.sh` passed on
local kind clusters, one and two nodes, with kindnet and Calico, the content
update, rotation and the manual checks (sections 32 to 34), and with the base
resources (analysis 6 GiB) on GitHub-hosted runners with Calico and Cilium,
local-path and the `csi-driver-host-path` CSI driver, with the content update,
shutdown during a scan and rotation (sections 35 and 36; workflow `k8s-verify`). Not run: managed clusters, other plugins and CSI drivers.

Start a new authorised task on its task branch, then replace this idle state
with its sanitised technical checkpoint. Follow [AI_WORKFLOW.md](AI_WORKFLOW.md)
for checkpoint fields, public repository privacy rules, takeover procedure and
the reset to idle when the task pull request is merged.

Technical task state only. Update this file on a task branch, never directly on
main.
