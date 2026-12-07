# Releasing Aegis Sentinel

For the owner. Releases are made by pushing a tag; nothing is published from a
branch.

## 1. Before the tag

1. The release branch is merged into `main` through a pull
   request with every check green: `tests`, `quality`, `docker`. The release
   workflow enforces this for the tagged commit itself: its `gate` job stops the
   release unless each of the three workflows has a successful run for exactly
   that commit (the push to `main` after the merge runs all three). Tag a
   commit only after those runs have finished. A run that failed only because
   GitHub started no runner for a job is re-run by `rerun-unstarted`; wait for
   that attempt too.
2. `ENGINE_VERSION` in `engine/config.py`, `version` in `pyproject.toml` and the
   `CHANGELOG.md` heading say the same version. The release workflow compares the tag with
   the first two only (M16); keep the changelog heading in step by hand.
3. No open blocker for this release in `docs/FINDINGS_REGISTER.md` (current status
   of every finding) and `docs/RELEASE_READINESS.md` (the 4.7 acceptance matrix,
   kept as history).

## 2. Tag

```bash
git switch main && git pull
# X.Y.Z: the version being released (the examples below use it too)
git tag -a vX.Y.Z -m "Aegis Sentinel X.Y.Z"
git push origin vX.Y.Z
```

A tag with a suffix (`vX.Y.Z-rc1`) becomes a pre-release. `release.yml` then:

| Job | Produces |
|---|---|
| `gate` | nothing: it fails the release when `tests`, `quality` or `docker` has no successful run for the tagged commit |
| `build` (Windows, macOS, Linux) | `hrd-scanner-<version>-<os>-<arch>.zip` / `.tar.gz`, smoke-tested by `build.py` (fails when a required layer is missing), and `<same name>.cdx.json`: the SBOM of the environment that build packaged |
| `image` | `aegis-sentinel-server-<version>-linux-amd64.tar.gz` (the server and proxy images, after `deploy/check-deployment.sh` passed on them), its `.cdx.json` (Python packages) and `.debian-packages.txt` |
| `publish` | `SHA256SUMS`, a keyless Sigstore signature (`*.sigstore.json`) for every file, and the GitHub release |

## 3. Verify what was published

```bash
sha256sum -c SHA256SUMS
python -m pip install sigstore
python -m sigstore verify github aegis-sentinel-server-X.Y.Z-linux-amd64.tar.gz \
  --cert-identity https://github.com/Abdelrahman-El-Maghraby/hybrid-ransomware-detector/.github/workflows/release.yml@refs/tags/vX.Y.Z
```

A customer installs the images offline with:

```bash
docker load -i aegis-sentinel-server-X.Y.Z-linux-amd64.tar.gz
AEGIS_VERSION=X.Y.Z docker compose up -d --no-build --wait
```

## 4. Code signing and notarisation (needs certificates: X2)

The desktop binaries are **unsigned** until the certificates exist. Sigstore
proves where a file came from; it does not change what Windows or macOS show.

* **Windows (Authenticode).** Needs a code-signing certificate from a CA, which
  today is issued on a hardware token or a cloud HSM. Sign `hrd-scanner.exe` (and
  the GUI executable) with `signtool sign /fd SHA256 /tr <RFC 3161 timestamp URL>
  /td SHA256 ...` before zipping, then `signtool verify /pa`. A newly signed
  publisher still builds SmartScreen reputation over time: signing reduces the
  warning; it does not guarantee that none is shown.
* **macOS (Developer ID + notarisation).** Needs an Apple Developer ID Application
  certificate. Sign with the hardened runtime (`codesign --options runtime
  --timestamp`), submit with `xcrun notarytool submit --wait`, then `xcrun stapler
  staple` the app. Gatekeeper then opens it without the `xattr` step in the README.
* In CI both steps go into the `build` job, before `package`, with the certificate
  in an encrypted secret or a signing service, and only on tags.

## 5. Notes for 4.9.0 (released 2026-12-07)

Order: the owner chose to tag `v4.9.0` directly on the release-prep merge
commit, without a `-rc1` pre-release; check the published files with section 3
right after. If the tag
is made on a later day, change the date in the `CHANGELOG.md` heading and the
README status line first.

Carry into the release notes (from `CHANGELOG.md`, "Upgrade notes" and "Known
limitations"):

* Linux: `WORKER_MEMORY_MB` 1 to 1023 is refused with isolation on; API lockout
  window and lockout time must be above 0.
* Some scans now read partial or locked where 4.8.0 said complete.
* Legal review is still open; Kubernetes ran on kind clusters only; no
  real-sample or real-service validation; desktop binaries are unsigned.

## 6. Notes for 4.8.0 (released 2026-11-25)

Order, as for 4.7.0: tag `v4.8.0-rc1` on the release-prep merge commit, check
the pre-release (section 3), then tag `v4.8.0` on the same commit.

Carry into the release notes (from `CHANGELOG.md`, "Upgrade notes" and "Known
limitations"):

* Create `deploy/secrets/smtp_password` before starting the new Compose file
  (empty when mail is off).
* Isolation startup failure now returns API 503 and CLI exit 3.
* Legal review is still open; Kubernetes has not been run on a cluster; no
  real-sample or real-service validation; desktop binaries are unsigned.

## 7. Notes for 4.7.0

Carry into the release notes:

* The start-up "Detection layers" line of the 4.6.0 binaries did not list `pe:on`
  (cosmetic; the layer ran). Fixed in the next release (PR #21).
