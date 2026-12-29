"""Pure helpers that turn scan results into text and colours (no widgets)."""

import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Any, Callable, Mapping, NamedTuple, Optional, Sequence, Tuple

from aegis_gui.common import (
    AMBER_SOFT,
    MUTED,
    OK,
    RED,
    REGISTRY,
    List,
    datetime,
    messagebox,
)
from engine.logs import printable


def mono_family() -> str:
    return {"Windows": "Consolas", "Darwin": "Menlo"}.get(platform.system(),
                                                          "DejaVu Sans Mono")


VIRUSTOTAL_REPORTS = "https://www.virustotal.com/"


def virustotal_link(link: Any) -> Optional[str]:
    """The VirusTotal report link of a result, or None (CR-30): a saved report file's
    `permalink` is not trusted, and webbrowser.open on macOS starts any URL scheme."""
    if isinstance(link, str) and link.startswith(VIRUSTOTAL_REPORTS) and link.isprintable():
        return link
    return None


def local_folder(file_path: Any) -> Optional[Path]:
    """The folder of a scanned file, or None when the result is not a local file
    (CR-30: a mailbox result's imap:// path)."""
    if not isinstance(file_path, str) or not file_path or "://" in file_path:
        return None
    return Path(file_path).parent


def open_path(path) -> None:
    """Open a file or folder with the OS default application."""
    path = str(path)
    try:
        if platform.system() == "Windows":
            os.startfile(path)  # type: ignore[attr-defined]  # noqa: S606 - opens a report/folder the user picked
        elif platform.system() == "Darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
    except Exception as e:
        messagebox.showerror("Open failed", f"Could not open:\n{path}\n\n{e}")


def mask_key(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return "Not set"
    if len(value) <= 10:
        return "Set"
    return f"{value[:3]}…{value[-4:]}"


def read_report(path: Path) -> List[dict]:
    """The results in a report file. A file that holds anything else is refused whole:
    half a report would read as a scan that found less."""
    results = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        raise ValueError("it does not hold scan results")
    return results


# The colour of each state a file, a check or the whole computer can be in.
STATE_COLOURS = {"danger": RED, "warning": AMBER_SOFT, "ok": OK, "none": MUTED}


def result_state(result: dict) -> str:
    """'danger', 'warning', 'none' or 'ok': the sign and the dot of a result. `Low` is no
    alarm (CR-60). A file that was not checked completely is a warning."""
    verdict = result_verdict(result)
    if verdict in ("High", "Critical"):
        return "danger"
    if verdict == "Medium" or (result.get("scan_status") or "complete") != "complete":
        return "warning"
    return "ok" if verdict == "Clean" else "none"


# --- The Overview page --------------------------------------------------------------

def count(n: int, thing: str) -> str:
    """'1 file', '3 files'."""
    return f"{n:,} {thing}" + ("" if n == 1 else "s")


def _still_there(result: dict, in_place: Callable[[str], bool]) -> bool:
    """False when the file was moved to quarantine or has left its folder since."""
    if (result.get("quarantine") or {}).get("original_removed"):
        return False
    path = result.get("file_path")
    return local_folder(path) is None or in_place(str(path))     # a mailbox has no folder


def overview_headline(results: Sequence[dict], in_place: Callable[[str], bool] = os.path.exists,
                      canary_report: Any = None, scanned: bool = False,
                      problem: str = "") -> Tuple[str, str]:
    """(state, sentence) at the top of the Overview page. The state is 'danger',
    'warning', 'ok' or 'none'. It reports what the last scan found; it never says that
    the computer is protected, which no scan can promise. `problem` is what kept that
    scan from checking every file: then it never reads as "No threats found"."""
    if canary_report is not None and canary_report.triggered:
        return "danger", "Ransomware may be running on this computer"
    if not results and not problem:
        return "none", ("The last scan found no files to check" if scanned
                        else "No scan has been run yet")
    dangerous = [r for r in results if result_verdict(r) in ("High", "Critical")]
    suspicious = [r for r in results if result_verdict(r) == "Medium"]
    for state, kind, found in (("danger", "dangerous", dangerous),
                               ("warning", "suspicious", suspicious)):
        left = sum(1 for r in found if _still_there(r, in_place))
        if left:
            return state, f"{count(left, f'{kind} file')} found"
    if problem:
        return "warning", problem
    found = dangerous + suspicious
    partial = sum(1 for r in results if (r.get("scan_status") or "complete") != "complete")
    if partial:
        return "warning", (f"No threats {'left' if found else 'found'}, but {count(partial, 'file')} "
                           f"{'was' if partial == 1 else 'were'} not fully checked")
    held = sum(1 for r in found if (r.get("quarantine") or {}).get("original_removed"))
    if held:
        kind = "dangerous" if dangerous else "suspicious"
        return "ok", (f"{count(held, f'{kind} file')} "
                      + ("was found and is" if held == 1 else "were found and are") + " in quarantine")
    low = sum(1 for r in results if result_verdict(r) == "Low" and _still_there(r, in_place))
    return "ok", (("No threats left from the last scan" if found else "No threats found")
                  + (f", {count(low, 'file')} {'is' if low == 1 else 'are'} low risk" if low else ""))


def size_text(size: Any) -> str:
    """'812 bytes', '35.8 KB', '1.2 MB'."""
    size = float(size or 0)
    if size < 1024:
        return count(int(size), "byte")
    return f"{size / 1024:,.1f} KB" if size < 1024 * 1024 else f"{size / 1024 / 1024:,.1f} MB"


def short_path(path: str, limit: int = 78) -> str:
    """A long path with its middle left out: the drive and the file name stay."""
    if len(path) <= limit:
        return path
    tail = limit * 2 // 3
    return f"{path[:limit - tail - 1]}…{path[-tail:]}"


def shorten(text: str, room: int, measure: Callable[[str], int], tail: int = 0) -> str:
    """`text` with "…" for the part that is wider than `room` (`measure` gives a width).
    The last `tail` characters stay: they show what a file "report.pdf.exe" really is."""
    if measure(text) <= room:
        return text
    cut = max(0, len(text) - tail)
    head, end = text[:cut], text[cut:]
    while head and measure(f"{head}…{end}") > room:
        head = head[:-1]
    return f"{head.rstrip()}…{end}"


def when_text(then: datetime, now: Optional[datetime] = None) -> str:
    """'today at 09:05', 'yesterday at 18:02', '14 December at 09:05'."""
    now = now or datetime.now()
    days = (now.date() - then.date()).days
    day = {0: "today", 1: "yesterday"}.get(days) or (
        f"{then.day} {then:%B}" + ("" if then.year == now.year else f" {then.year}"))
    return f"{day} at {then:%H:%M}"


class Step(NamedTuple):
    """Something the user still has to do, and the page where it is done."""
    title: str
    text: str
    button: str
    page: str


def setup_steps(folders: int, decoys: int, problems: int) -> List[Step]:
    """What is worth doing now, the most important first. Services that are optional
    (VirusTotal, the language model, the malware list) are not nagged about here."""
    steps = []
    if not folders:
        steps.append(Step("No folders chosen", "Choose the folders to scan.", "Choose", "scan"))
    if problems:
        steps.append(Step(f"{count(problems, 'check')} cannot run on this computer",
                          "Scans are marked partial until this is fixed.", "Show", "settings"))
    if not decoys:
        steps.append(Step("Decoy files are not set up",
                          "They raise the alarm when ransomware starts changing your files.",
                          "Set up", "protection"))
    return steps


# --- The Scan page ------------------------------------------------------------------

class TypeGroup(NamedTuple):
    title: str
    text: str
    extensions: Tuple[str, ...]


_TYPE_GROUPS = (
    ("Documents", "PDF, Word, Excel, PowerPoint, Visio, OneNote, text",
     ".pdf .docx .doc .docm .dotx .dotm .dot .rtf .xlsx .xlsm .xls .xlsb .xltx .xltm .xlt .xlam "
     ".xla .xlm .pptx .pptm .ppt .potx .potm .pot .ppsx .ppsm .pps .ppam .ppa .sldm .one .csv .iqy .txt "
     ".vsdx .vsdm .vssx .vssm .vstx .vstm .vsd .vss .vst .pub .mpp .wbk .wiz .xlw .xlk .slk .xml"),
    ("E-mail and web pages", "Saved messages, HTML and SVG",
     ".eml .msg .html .htm .shtml .shtm .xhtml .xht .mht .mhtml .svg"),
    ("Programs, scripts and shortcuts", "Also when they have another name, like update.dat",
     ".exe .dll .scr .com .pif .cpl .sys .elf .msi .xll .chm .lnk .url .msc .js .jse .vbs .vbe "
     ".wsf .wsh .hta .ps1 .psm1 .bat .cmd .sh .command "
     ".library-ms .settingcontent-ms .scf .rdp .reg .sct .jnlp .appinstaller"),
    ("Archives and disk images", "The files inside are checked too",
     ".zip .7z .rar .tar .tgz .gz .iso .img .dmg .pkg .mpkg "
     ".xz .bz2 .txz .tbz .tbz2 .jar .msix .appx .msixbundle .appxbundle .cab .arj .ace .vhd .vhdx"),
    ("Pictures", "Checked for QR codes and hidden data", ".jpg .jpeg .png .gif .bmp .webp"))


def file_type_groups(extensions: Sequence[str]) -> List[TypeGroup]:
    """The supported file types in groups a person can choose from. A type that is in
    no group yet is offered under "Other files"."""
    groups = [TypeGroup(title, text, tuple(e for e in names.split() if e in extensions))
              for title, text, names in _TYPE_GROUPS]
    known = {e for g in groups for e in g.extensions}
    other = tuple(e for e in extensions if e not in known)
    return groups + ([TypeGroup("Other files", "", other)] if other else [])


def result_verdict(result: dict) -> str:
    """The engine's verdict band, with a fallback for legacy (pre-v3) results."""
    v = result.get("verdict")
    if v:
        return v
    if not result.get("is_malicious"):
        return "Clean"
    sev = float(result.get("severity_score", 0) or 0)   # legacy 0-10
    if sev >= 8:
        return "Critical"
    if sev >= 5:
        return "High"
    if sev >= 2.5:
        return "Medium"
    return "Low"


def verdict_text(result: dict) -> str:
    """The verdict as shown: a scan that was not complete never reads as plain
    "Clean" (engine/completeness.py)."""
    status = result.get("scan_status") or "complete"
    verdict = result_verdict(result)
    return verdict if status == "complete" else f"{verdict} ({status} scan)"


def gap_text(result: dict) -> str:
    """The checks that could not look at everything ('' when the scan is complete); the
    result window says why (gap_rows). Of a file that was not checked at all, the reason."""
    status = result.get("scan_status") or "complete"
    if status == "complete":
        return ""
    gaps = result.get("incomplete_reasons") or []
    if status == "failed" and gaps:
        return f"not checked: {printable(gaps[0].get('reason') or 'the scan failed')}"
    names = dict.fromkeys(CHECK_NAMES.get(g.get("layer"), g.get("layer") or "a part of the file")
                          for g in gaps)
    return "not fully checked" + (f": {', '.join(names)}" if names else "")


def gap_rows(result: dict, limit: int = 20) -> list:
    """(layer, reason, where) for every gap of an incomplete scan, worst first as
    the engine recorded them; [] for a complete one. `where` is the member path
    inside a container, or ''."""
    reasons = result.get("incomplete_reasons") or []
    if (result.get("scan_status") or "complete") == "complete":
        return []
    top = result.get("file_path")
    rows = [(str(r.get("layer") or "?"), str(r.get("reason") or ""),
             "" if (r.get("member_path") or top) == top else str(r.get("member_path")))
            for r in reasons[:limit]]
    if len(reasons) > limit:
        rows.append(("", f"... {len(reasons) - limit} more in the JSON report", ""))
    return rows


def provenance_rows(result: dict) -> list:
    """(label, value) of what produced the result: rules, registry and schema,
    profile, external services, and the layers that did not run on this file."""
    pv = result.get("provenance") or {}
    if not pv:
        return []
    rules = pv.get("rules") or {}
    sha = str(rules.get("sha256") or "")
    rows = [("Rules", f"{rules.get('version') or rules.get('source', 'none')} "
                      f"({rules.get('files', 0)} file(s)" + (f", sha256 {sha[:16]}" if sha else "") + ")"),
            ("Registry", f"{pv.get('registry_version', '?')}  ·  schema {pv.get('schema_version', '?')}"),
            ("Profile", str(pv.get("profile", "standard"))),
            ("Services", ", ".join(f"{k} {v}" for k, v in (pv.get("external_services") or {}).items())
             or "n/a")]
    for key, label in (("layers_down", "Down here"), ("layers_unavailable", "Unavailable"),
                       ("layers_failed", "Failed"), ("layers_skipped", "Skipped")):
        items = [(i.get("layer"), i.get("reason")) if isinstance(i, dict) else (i, "")
                 for i in (pv.get(key) or [])]
        if items:
            rows.append((label, "; ".join(f"{n}: {why}" if why else str(n) for n, why in items)))
    sent = [f"{s.get('service')}: {', '.join(s.get('sent') or [])}"
            + (f" ({s['destination']})" if s.get("destination") else "")
            + (f" for {s['member_path']}" if s.get("member_path") else "")
            for s in pv.get("shared") or []]
    rows.append(("Sent outside", "; ".join(sent) if sent else "nothing"))
    return rows


def diagnostic_rows(states: dict, warnings=()) -> list:
    """(level, text) for the Diagnostics panel and the first-run check:
    'problem'  a layer the supported edition requires is down (scans are partial),
    'note'     an optional layer is down, or a layer is switched off by a setting,
    'warning'  a configuration warning from the start-up validation."""
    from engine.capabilities import DISABLED, DOWN, PRODUCTION_REQUIRED
    rows = []
    for name, st in states.items():
        if st.get("state") == DOWN:
            level = "problem" if name in PRODUCTION_REQUIRED else "note"
            rows.append((level, f"{name}: {st.get('detail') or 'unavailable'}"))
        elif st.get("state") == DISABLED:
            rows.append(("note", f"{name}: off ({st.get('detail') or 'switched off'})"))
        elif "install" in str(st.get("detail") or ""):     # up, but with a gap (bsdtar RAR)
            rows.append(("note", f"{name}: {st['detail']}"))
    rows += [("warning", str(w)) for w in warnings]
    order = {"problem": 0, "warning": 1, "note": 2}
    return sorted(rows, key=lambda r: order[r[0]])


# Every detection layer (engine/layers.py) as people know it, for the Settings page.
CHECK_NAMES = {
    "hashes": "File fingerprints", "allowlist": "Files you trust",
    "local-db": "Known malware list", "fuzzy": "Files like known malware",
    "macro": "Office macros", "yara": "YARA rules", "integrity": "Disguised or encrypted files",
    "elf": "Linux programs", "pe": "Windows programs", "script": "Scripts",
    "shortcut": "Shortcuts",
    "mail": "E-mail senders, links and attachments",
    "prompt-guard": "Hidden text and orders to an AI", "relationships": "Links in Office files",
    "qr": "QR codes", "archive": "Files inside archives", "web": "Web pages",
    "embedded": "Files and commands in documents", "emulation": "Running scripts in an emulator",
    "ml": "Statistical check", "llm": "Language model", "virustotal": "VirusTotal",
    "sandbox": "Sandbox"}


def llm_text(backend: Any) -> str:
    """Which language model reads the documents, and whether their text leaves this
    computer (L-C6: asked of the backend, not guessed from its class); '' when none does."""
    if backend is None or not backend.available:
        return ""
    model = getattr(backend, "model", "") or backend.name
    return f"{model}, on this computer" if backend.is_local else \
        f"{model}, in the cloud: the text of your documents leaves this computer"


def check_rows(states: Mapping[str, Mapping[str, Any]], llm_backend: Any = None
               ) -> List[Tuple[str, str, str]]:
    """(name, detail, state in a word) of every check, in the order they run."""
    from engine.capabilities import DISABLED, DOWN
    rows = []
    for name, st in states.items():
        detail = str(st.get("detail") or "")
        word = {DOWN: "Cannot run", DISABLED: "Off"}.get(str(st.get("state")), "Ready")
        if name == "llm" and word == "Ready":
            detail = llm_text(llm_backend) or detail
        if name == "local-db" and detail.startswith("0 "):    # it runs, and can find nothing
            word, detail = "Empty", "Import a list on the Known malware page."
        rows.append((CHECK_NAMES.get(name, name), detail, word))
    return rows


def diagnostics_text(rows: list, version: str, system: str) -> str:
    """The copyable report (no paths, keys or file names)."""
    lines = [f"Aegis Sentinel {version} on {system}"]
    lines += [f"[{level}] {text}" for level, text in rows] or ["every layer is up"]
    return "\n".join(lines)


def result_risk(result: dict) -> int:
    """The 0-100 risk score, derived from the legacy severity for old results."""
    if "risk_score" in result and result.get("risk_score") is not None:
        return int(result.get("risk_score") or 0)
    return int(round(float(result.get("severity_score", 0) or 0) * 10))


def top_reasons(result: dict, limit: int = 2) -> str:
    """The strongest reasons behind a verdict, in words, e.g.
    'program disguised as a document · YARA rule match'."""
    contribs = (result.get("score_breakdown") or {}).get("contributions") or []
    out: List[str] = []
    for c in sorted(contribs, key=lambda c: -float(c.get("points", 0) or 0)):
        name = str(c.get("indicator", ""))
        where = ""
        if ":" in name:
            prefix, name = name.split(":", 1)
            where = " (attachment)" if prefix.startswith("mail") else " (inside)"
        label = REGISTRY.label(name) + where
        if label not in out:
            out.append(label)
        if len(out) >= limit:
            break
    return "  ·  ".join(out) if out else "nothing found"


# Markers the LLM layer emits when it did not actually analyse the document
# (no backend, no key, or nothing to read). Used to render a "skipped" state.
_LLM_SKIP_MARKERS = ("not configured", "layer skipped", "no llm backend",
                     "not installed", "no content or strings")


def llm_skipped(ai: dict) -> bool:
    # L-G1: the model's own text may contain a marker; an answer it gave is never
    # "skipped". The markers remain for results saved before `analyzed` existed.
    if ai.get("analyzed") is True or ai.get("is_malicious"):
        return False
    detail = str(ai.get("details", "")).lower()
    return any(marker in detail for marker in _LLM_SKIP_MARKERS)


def _db_token(sr: dict) -> List[str]:
    return ["DB✓" if sr.get("local_database", {}).get("is_malicious") else "DB–"]


def _fuzzy_token(sr: dict) -> List[str]:
    fuzzy = sr.get("fuzzy_hash", {})
    if not fuzzy.get("available"):
        return []
    return ["fuzzy✓" if fuzzy.get("matched") else "fuzzy–"]


def _macro_token(sr: dict) -> List[str]:
    macro = sr.get("macro_analysis", {})
    if not macro.get("available"):
        return []
    if not macro.get("has_macros"):
        return ["macro–"]
    if macro.get("critical"):
        return ["macro!"]                   # exec/download primitive present
    return ["macro⚡" if macro.get("autoexec") else "macro✓"]   # ⚡ = auto-run trigger


def _yara_token(sr: dict) -> List[str]:
    yara = sr.get("yara", {})
    if not yara.get("available"):
        return []
    n = len(yara.get("matches", []) or [])
    return [f"yara✓{n}" if yara.get("matched") else "yara–"]


def _integrity_token(sr: dict) -> List[str]:
    integ = sr.get("file_integrity", {})
    for key, token in (("disguised_executable", "exe!"),   # program behind a document name
                       ("encrypted_likely", "enc!"),       # content looks encrypted (impact)
                       ("format_mismatch", "fmt?")):
        if integ.get(key):
            return [token]
    return []


def _guard_token(sr: dict) -> List[str]:
    guard = sr.get("prompt_guard", {})
    status = guard.get("injection_status")
    if status in ("confirmed", "suspicious"):
        return ["inj!" if status == "confirmed" else "inj?"]
    return ["hidden"] if guard.get("hidden_text_found") else []


def _external_token(sr: dict) -> List[str]:
    return ["ext!"] if sr.get("relationships", {}).get("suspicious") else []   # remote template


def _container_token(sr: dict, key: str, members: str, count: str, flags: str,
                     label: str) -> List[str]:
    box = sr.get(key, {})
    if not box:
        return []
    bad = sum(1 for m in box.get(members, []) or []
              if m.get("verdict", "Clean") != "Clean" or m.get(flags))
    return [f"{label}{box.get(count, 0)}" + (f"!{bad}" if bad else "")]


def _archive_token(sr: dict) -> List[str]:
    return _container_token(sr, "archive", "member_results", "member_count",
                            "archive_flags", "arc")


def _mail_tokens(sr: dict) -> List[str]:
    out = _container_token(sr, "mail", "attachment_results", "attachment_count",
                           "mail_flags", "mail")
    mail = sr.get("mail", {})
    if mail and ((mail.get("auth") or {}).get("failures") or mail.get("display_name_spoof")):
        out.append("spoof!")                # authentication failure / display-name spoof
    return out


def _web_token(sr: dict) -> List[str]:
    web = sr.get("web", {})
    if not web:
        return []
    if web.get("smuggling"):
        return ["smuggle!"]                 # HTML smuggling with an embedded payload
    risky = web.get("svg_active") or web.get("credential_form") or web.get("payloads")
    return ["web!" if risky else "web"]


def _payload_token(sr: dict) -> List[str]:
    return ["img+payload!"] if (sr.get("file_integrity") or {}).get("appended_payload") else []


def _ml_token(sr: dict) -> List[str]:
    ml = sr.get("ml_classifier", {})
    if ml.get("label") != "suspicious":
        return []
    return [f"ml {float(ml.get('probability', 0)):.2f}"]


def _vt_token(sr: dict) -> List[str]:
    vt = sr.get("virustotal", {})
    if "not configured" in str(vt.get("details", "")):
        return ["VT off"]
    if vt.get("error"):
        return ["VT err"]
    if vt.get("not_found"):
        return ["VT new"]
    if vt.get("total_engines"):
        hits = vt.get("malicious_detections", 0) + vt.get("suspicious_detections", 0)
        return [f"VT {hits}/{vt.get('total_engines', 0)}"]
    return []


def _ai_token(sr: dict) -> List[str]:
    ai = sr.get("chatgpt_analysis", {})
    return [] if llm_skipped(ai) else [f"AI {float(ai.get('confidence', 0) or 0):.2f}"]


# One function per layer, in display order. v4+ layers only show a token when
# they found something, to keep the row short.
LAYER_TOKENS = (_db_token, _fuzzy_token, _macro_token, _yara_token, _integrity_token,
                _guard_token, _external_token, _archive_token, _mail_tokens, _web_token,
                _payload_token, _ml_token, _vt_token, _ai_token)


def layers_summary(result: dict) -> str:
    """Compact per-layer breakdown, e.g. 'DB– fuzzy– macro✓ yara✓ VT14/72 AI0.80'.

    Only the layers that actually ran contribute a token; unavailable/skipped
    layers are omitted so the line stays readable."""
    sr = result.get("scan_results", {})
    return "  ".join(token for layer in LAYER_TOKENS for token in layer(sr))


def humanize_delta(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, m = seconds // 3600, (seconds % 3600) // 60
    if h:
        return f"{h}h {m:02d}m"
    if m:
        return f"{m}m"
    return "<1m"
