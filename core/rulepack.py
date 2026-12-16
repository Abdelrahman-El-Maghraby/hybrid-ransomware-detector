"""
Signed detection-content packs: YARA rules and fuzzy signatures that update
without a new program release.

A pack is a gzip'd tar with a manifest.json (version, creation time, minimum
engine version, SHA-256 of every file) plus a detached Ed25519 signature of the
whole archive (`<pack>.sig`). The scanner installs a pack only if

  * the signature verifies against one of the trusted public keys
    (RULEPACK_PUBLIC_KEYS, base64, comma-separated - never taken from the pack),
  * every file in the archive is listed in the manifest with a matching hash,
  * every member is a plain file under rules/ (.yar / .yara) or the fuzzy
    signature file - no links, no absolute or ../ paths, bounded sizes,
  * its version is purely numeric (`2026.11.02`; at most six dot-separated
    parts) - it names the install folder, so nothing else is accepted - and
    newer than the installed one - always: an older or the same
    pack is refused, so a pack whose rules are known to be bypassed cannot be
    replayed. A rollback after a defective update is a *signed rollback*: the
    publisher re-issues the previous good content under a new, higher version
    (`rollback_pack`, manifest field `rollback_of`),
  * the rules compile.

Installed packs live in DATA_DIR/rulepacks/<version>/; `active.json` points at
the one in use and records the key that signed it. A pack whose signing key is
no longer trusted (removed from RULEPACK_PUBLIC_KEYS after a key compromise) is
not used, and does not block installing a pack signed by a trusted key. With
no key configured at all, a pack that records its signer is not used either
(M27). See docs/RULE_PACKS.md.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import os
import re
import shutil
import tarfile
import time
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PathLike = Union[str, Path]
logger = logging.getLogger("RansomwareScanner")

MAX_PACK_BYTES = 50 * 1024 * 1024
MAX_MEMBER_BYTES = 20 * 1024 * 1024
MAX_MEMBERS = 2000
FUZZY_NAME = "fuzzy_signatures.json"
# A version names the install folder (rulepacks/<version>/), so only digits and
# dots: no separators, no "..", no drive letters (PR-01).
_VERSION = re.compile(r"^[0-9]+(\.[0-9]+){0,5}$")


class RulePackError(Exception):
    pass


def check_version(version: object, what: str = "version") -> str:
    """The version string if it is purely numeric (`2026.11.02`), else RulePackError."""
    v = str(version) if isinstance(version, (str, int)) else ""
    if not _VERSION.fullmatch(v):
        raise RulePackError(f"pack {what} {str(version)[:40]!r} is not numeric "
                            "(digits and dots only, for example 2026.11.02)")
    return v


def _version_key(v: str) -> Tuple[Tuple[int, Union[int, str]], ...]:
    parts: List[Tuple[int, Union[int, str]]] = []
    for p in v.replace("-", ".").split("."):
        parts.append((0, int(p)) if p.isdigit() else (1, p))
    return tuple(parts)


# ------------------------------------------------------------------ keys
def generate_keypair(out_dir: PathLike) -> Tuple[Path, str]:
    """Write private.pem (mode 0600) and return (path, base64 public key)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    priv = out / "rulepack_private.pem"
    priv.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    priv.chmod(0o600)
    pub = base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    (out / "rulepack_public.txt").write_text(pub + "\n")
    return priv, pub


def _load_private(path: PathLike) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise RulePackError("not an Ed25519 private key")
    return key


def key_fingerprint(key: Ed25519PublicKey) -> str:
    """First 16 hex digits of the SHA-256 of the raw public key."""
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def trusted_fingerprints(encoded: Iterable[str]) -> List[str]:
    return [key_fingerprint(k) for k in _public_keys(encoded)]


def _public_keys(encoded: Iterable[str]) -> List[Ed25519PublicKey]:
    """The valid keys. A malformed entry (not base64, not 32 bytes) is skipped with a
    warning: it trusts nothing, and one typo no longer stops every entry point at
    start-up (audit A5). With no valid key a signed pack is still refused."""
    keys = []
    for k in encoded:
        k = k.strip()
        if not k:
            continue
        try:
            keys.append(Ed25519PublicKey.from_public_bytes(base64.b64decode(k)))
        except ValueError:
            logger.warning("Ignoring a RULEPACK_PUBLIC_KEYS entry that is not a base64 "
                           "Ed25519 public key", extra={"event": "rulepack_bad_key"})
    return keys


# ------------------------------------------------------------------ build / sign
def build_pack(rules_dir: PathLike, version: str, out: PathLike,
               fuzzy_db: Optional[PathLike] = None, min_engine: str = "4.4.0") -> Path:
    version = check_version(version)
    rules = sorted(p for p in Path(rules_dir).glob("*.yar*") if p.is_file())
    if not rules:
        raise RulePackError(f"no .yar files in {rules_dir}")
    files: Dict[str, bytes] = {f"rules/{p.name}": p.read_bytes() for p in rules}
    if fuzzy_db:
        files[FUZZY_NAME] = Path(fuzzy_db).read_bytes()
    manifest = {"format": 1, "version": version, "created": int(time.time()),
                "min_engine": min_engine,
                "files": {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}}
    return _write_pack(files, manifest, out)


def rollback_pack(previous: PathLike, public_keys: Iterable[str], version: str,
                  out: PathLike, signature: Optional[PathLike] = None) -> Path:
    """Publisher side: the content of a previous, verified pack under a new and
    higher `version`, with `rollback_of` naming the version it replaces. Sign it
    like any pack; installs accept it because its version is newer."""
    version = check_version(version)
    checked = verify_pack(previous, public_keys, signature)
    old = checked["manifest"]
    files = checked["files"]
    manifest = {"format": 1, "version": version, "created": int(time.time()),
                "min_engine": old.get("min_engine", "4.4.0"),
                "rollback_of": str(old.get("version", "")),
                "files": {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}}
    return _write_pack(files, manifest, out)


def _write_pack(files: Dict[str, bytes], manifest: Dict[str, Any], out: PathLike) -> Path:
    out = Path(out)
    with tarfile.open(out, "w:gz") as tar:
        for name, data in [("manifest.json", json.dumps(manifest, indent=1).encode())] + sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(data), 0, 0o644
            tar.addfile(info, io.BytesIO(data))
    return out


def sign_pack(pack: PathLike, private_key: PathLike) -> Path:
    sig = _load_private(private_key).sign(Path(pack).read_bytes())
    out = Path(str(pack) + ".sig")
    out.write_text(base64.b64encode(sig).decode() + "\n")
    return out


# ------------------------------------------------------------------ verify / install
def verify_pack(pack: PathLike, public_keys: Iterable[str],
                signature: Optional[PathLike] = None) -> Dict[str, Any]:
    """Check signature and contents; returns {manifest, files} (bytes in memory)."""
    pack = Path(pack)
    public_keys = list(public_keys)
    if pack.stat().st_size > MAX_PACK_BYTES:
        raise RulePackError("pack is larger than the limit")
    if not _public_keys(public_keys):
        raise RulePackError("no trusted public key configured (RULEPACK_PUBLIC_KEYS)")
    sig_path = Path(signature) if signature else Path(str(pack) + ".sig")
    if not sig_path.is_file():
        raise RulePackError(f"signature file missing: {sig_path.name}")
    return verify_pack_bytes(pack.read_bytes(), sig_path.read_text(), public_keys)


def verify_pack_bytes(data: bytes, signature_b64: str, public_keys: Iterable[str]) -> Dict[str, Any]:
    """verify_pack for a pack held in memory (the console checks an upload this
    way): the archive bytes and the base64 text of its detached signature."""
    if len(data) > MAX_PACK_BYTES:
        raise RulePackError("pack is larger than the limit")
    keys = _public_keys(public_keys)
    if not keys:
        raise RulePackError("no trusted public key configured (RULEPACK_PUBLIC_KEYS)")
    try:
        sig = base64.b64decode(str(signature_b64 or "").strip(), validate=True)
    except (ValueError, TypeError):
        raise RulePackError("signature is not base64") from None
    signer = ""
    for key in keys:
        try:
            key.verify(sig, data)
            signer = key_fingerprint(key)
            break
        except InvalidSignature:
            continue
    else:
        raise RulePackError("signature does not match any trusted key")

    files: Dict[str, bytes] = {}
    manifest = None
    try:
        tar = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError):
        raise RulePackError("pack is not a gzip'd tar archive") from None
    with tar:
        members = tar.getmembers()
        if len(members) > MAX_MEMBERS:
            raise RulePackError("too many files in pack")
        for m in members:
            name = m.name
            pp = PurePosixPath(name)
            if not m.isfile() or pp.is_absolute() or ".." in pp.parts:
                raise RulePackError(f"unsafe entry in pack: {name}")
            if m.size > MAX_MEMBER_BYTES:
                raise RulePackError(f"entry too large: {name}")
            if name == "manifest.json":
                manifest = json.loads(tar.extractfile(m).read())          # type: ignore[union-attr]
                continue
            if not ((len(pp.parts) == 2 and pp.parts[0] == "rules"
                     and pp.suffix.lower() in (".yar", ".yara")) or name == FUZZY_NAME):
                raise RulePackError(f"unexpected file in pack: {name}")
            files[name] = tar.extractfile(m).read()                       # type: ignore[union-attr]
    if not isinstance(manifest, dict) or not manifest:
        raise RulePackError("manifest.json missing")
    check_version(manifest.get("version", ""))
    if manifest.get("rollback_of") is not None:
        check_version(manifest["rollback_of"], "rollback_of")
    listed = manifest.get("files") or {}
    if set(listed) != set(files):
        raise RulePackError("manifest does not list exactly the files in the pack")
    for name, blob in files.items():
        if hashlib.sha256(blob).hexdigest() != listed[name]:
            raise RulePackError(f"hash mismatch for {name}")
    return {"manifest": manifest, "files": files, "signer": signer}


def active_pack(data_dir: PathLike, public_keys: Optional[Iterable[str]] = None) -> Optional[Dict[str, Any]]:
    """The installed pack in use, or None. A pack whose signing key is not among
    `public_keys` is not used (key compromise: remove the key and the content it
    signed is dropped at once). M27 (owner-approved 2026-11-12): that holds when
    no key is configured at all, too; the bundled rules are used instead and a
    warning is logged. Packs installed before 4.7 did not record their signer
    and are kept."""
    f = Path(data_dir) / "rulepacks" / "active.json"
    if not f.exists():
        return None                                     # no pack installed
    try:
        info: Dict[str, Any] = json.loads(f.read_text())
        rules_dir = Path(info["path"]) / "rules"
    except Exception as e:
        logger.warning("Rule pack record %s cannot be read (%s): bundled rules instead.",
                       f, type(e).__name__, extra={"event": "rulepack_unreadable"})
        return None
    if not rules_dir.is_dir():
        logger.warning("Rule pack %s has no rules folder: bundled rules instead.",
                       info.get("version"), extra={"event": "rulepack_unreadable"})
        return None
    keys = [k for k in (public_keys or []) if str(k).strip()]
    signer = info.get("signer")
    if signer and not keys:
        logger.warning("Rule pack %s was signed by key %s, but no key is configured "
                       "(RULEPACK_PUBLIC_KEYS): not used (bundled rules instead). Set the "
                       "key again to use the pack.", info.get("version"), signer,
                       extra={"event": "rulepack_no_key"})
        return None
    if signer and signer not in trusted_fingerprints(keys):
        logger.warning("Rule pack %s was signed by key %s, which is no longer trusted: not "
                       "used (bundled rules instead).", info.get("version"), signer,
                       extra={"event": "rulepack_untrusted"})
        return None
    return info


def install_pack(pack: PathLike, data_dir: PathLike, public_keys: Iterable[str],
                 engine_version: str, allow_downgrade: bool = False,
                 signature: Optional[PathLike] = None) -> Dict[str, Any]:
    if allow_downgrade:
        raise RulePackError("older content is not installed (it could be a replay of a pack "
                            "with known gaps); ask the publisher for a signed rollback - the "
                            "previous rules under a new version (docs/RULE_PACKS.md)")
    keys = list(public_keys)
    checked = verify_pack(pack, keys, signature)
    m = checked["manifest"]
    version = check_version(m.get("version", ""))      # verify_pack checked it too
    if _version_key(str(m.get("min_engine", "0"))) > _version_key(engine_version.split("-")[0]):
        raise RulePackError(f"pack needs engine {m.get('min_engine')} or newer")
    current = active_pack(data_dir, keys)      # one signed by a distrusted key: no block
    if current and _version_key(version) <= _version_key(current["version"]):
        raise RulePackError(f"pack {version} is not newer than installed {current['version']}")

    root = Path(data_dir) / "rulepacks"
    root.mkdir(parents=True, exist_ok=True)
    real_root = root.resolve()
    staging = root / f".staging-{version}"
    final = root / version
    for d in (staging, final):                          # a numeric version cannot escape;
        if d.resolve().parent != real_root:             # also refuse a link planted there
            raise RulePackError(f"install folder for {version} is outside {root}")
    shutil.rmtree(staging, ignore_errors=True)
    (staging / "rules").mkdir(parents=True)
    for name, blob in checked["files"].items():
        (staging / name).write_bytes(blob)
    try:
        import yara

        from detectors.yara_engine import YARA_EXTERNALS
        yara.compile(filepaths={p.name: str(p) for p in (staging / "rules").iterdir()},
                     externals=YARA_EXTERNALS)
    except ImportError:
        pass
    except Exception as e:
        shutil.rmtree(staging, ignore_errors=True)
        raise RulePackError(f"rules do not compile: {e}") from e
    shutil.rmtree(final, ignore_errors=True)
    staging.rename(final)
    info = {"version": version, "path": str(final), "installed": int(time.time()),
            "files": len(checked["files"]), "has_fuzzy": FUZZY_NAME in checked["files"],
            "signer": checked["signer"]}
    if m.get("rollback_of"):
        info["rollback_of"] = str(m["rollback_of"])
    tmp = root / ".active.json.tmp"
    tmp.write_text(json.dumps(info, indent=1))
    os.replace(tmp, root / "active.json")               # atomic: never a half-written record
    return info
