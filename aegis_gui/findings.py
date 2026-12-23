"""What each check found in one file, in words: the evidence in the result window.

Pure functions over a saved result, no widgets. A result can come from a report file, so
nothing in it is trusted: every text is one printable line (L-E9) and every web address is
written so that it cannot be opened by mistake."""

import re
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from aegis_gui.common import REGISTRY, RS
from aegis_gui.formatting import CHECK_NAMES, count, llm_skipped, result_risk, verdict_text
from engine.logs import printable
from engine.plugins import PREFIX as PLUGIN_PREFIX

_ADDRESS = re.compile(r"https?://[^\s;,'\")]+")


def safe_line(text: Any, limit: int = 400) -> str:
    """`text` on one line, its web addresses disarmed."""
    line = _ADDRESS.sub(lambda m: RS.defang(m.group(0)), printable(text))
    return line if len(line) <= limit else line[:limit - 1] + "…"


# --- Why the file got its verdict ---------------------------------------------------

class Reason(NamedTuple):
    title: str
    text: str
    points: float


def reasons(result: Mapping[str, Any]) -> List[Reason]:
    """Everything that was scored, the strongest first."""
    out = []
    for c in (result.get("score_breakdown") or {}).get("contributions") or []:
        name = str(c.get("indicator", "?"))
        where = "" if ":" not in name else (
            " in an attachment" if name.startswith("mail") else " inside")
        label = safe_line(REGISTRY.label(name)) + where
        out.append(Reason(label[:1].upper() + label[1:], safe_line(c.get("detail") or ""),
                          float(c.get("points", 0) or 0)))
    return sorted(out, key=lambda r: -r.points)


# --- What each check found ----------------------------------------------------------

FOUND, CLEAN, NOT_RUN = "Found something", "Nothing found", "Did not run"


class Finding(NamedTuple):
    check: str
    state: str                       # FOUND, CLEAN or NOT_RUN
    text: str
    evidence: Tuple[str, ...] = ()


Data = Dict[str, Any]
# found something?, sentence, evidence; None when the check is not for this kind of file
Answer = Optional[Tuple[bool, str, List[str]]]


def _listed(label: str, items: Any, limit: int = 8) -> List[str]:
    items = list(items or [])
    more = f" and {len(items) - limit} more" if len(items) > limit else ""
    return [f"{label}: {', '.join(map(str, items[:limit]))}{more}"] if items else []


def _members(members: Any, limit: int = 30) -> List[str]:
    """Files inside a container, one line each; the worst first."""
    members = sorted(members or [], key=lambda m: -result_risk(m))
    out = []
    for m in members[:limit]:
        flags = [f.replace("_", " ") for f in [*(m.get("archive_flags") or []),
                                               *(m.get("mail_flags") or [])]]
        out.append(f"{str(m.get('name', '?')).split('!/', 1)[-1]}: {verdict_text(m)}, risk "
                   f"{result_risk(m)}" + (f" ({', '.join(flags)})" if flags else ""))
    return out + ([f"and {len(members) - limit} more"] if len(members) > limit else [])


def _marked(members: Any) -> bool:
    """A file inside has points, so the file that holds it has them, too."""
    return any(result_risk(m) > 0 for m in members or [])


def _local_db(d: Data) -> Answer:
    hit = bool(d.get("is_malicious"))
    return hit, "Its fingerprint is on the list." if hit else "Its fingerprint is not on the list.", []


def _fuzzy(d: Data) -> Answer:
    confidence = [f"Confidence: {float(d.get('best_confidence') or 0):.2f}"] if d.get("matched") else []
    return bool(d.get("matched")), d.get("detail") or "", confidence + [
        f"{label}: {d[key]}" for key, label in (("tlsh", "TLSH"), ("ssdeep", "ssdeep")) if d.get(key)]


def _macro(d: Data) -> Answer:
    if str(d.get("detail") or "").startswith("Not an Office document"):
        return None
    dropper = bool(d.get("autoexec") and d.get("critical"))
    evidence = [
        *_listed("Runs by itself", d.get("autoexec")), *_listed("Can run or download", d.get("critical")),
        *_listed("Suspicious", d.get("suspicious")), *_listed("Addresses and files", d.get("iocs"), 6),
        *_listed("Excel 4.0 macro sheets", d.get("xlm_evidence"))]
    if d.get("vba_stomping"):
        evidence.append("VBA stomping: the code that runs is not the code that is shown, "
                        "which is done on purpose.")
    text = ("A macro that runs by itself and can run or download programs, the usual way a "
            "document drops malware." if dropper else
            "The document has macros." if d.get("has_macros") else d.get("detail") or "")
    return bool(evidence), text, evidence


def _yara(d: Data) -> Answer:
    matches = d.get("matches") or []
    return bool(d.get("matched")), (
        f"{len(matches)} matched." if d.get("matched") else d.get("detail") or ""), [
        f"{m.get('rule', '?')} ({m.get('severity', 'medium')})"
        + (f": {m['description']}" if m.get("description") else "") for m in matches]


def _integrity(d: Data) -> Answer:
    found = any(d.get(k) for k in ("disguised_executable", "encrypted_likely", "format_mismatch",
                                   "appended_payload", "rtlo_name", "double_extension"))
    return found, d.get("detail") or "", [
        *map(str, d.get("notes") or []),
        f"Format {d.get('detected_format', '?')}, entropy "
        f"{float(d.get('sample_entropy') or 0):.3f} bits per byte, chi-square "
        f"{float(d.get('sample_chi_square') or 0):.0f}"]


def _elf(d: Data) -> Answer:
    if not d.get("is_elf"):
        return None
    return any(d.get(k) for k in ("behaviour", "packed", "no_section_table", "malformed")), \
        d.get("detail") or "", []


def _pe(d: Data) -> Answer:
    if not d.get("is_pe"):
        return None
    broken_signature = (d.get("authenticode") or {}).get("status") in ("digest_mismatch",
                                                                       "bad_signature")
    found = broken_signature or any(d.get(k) for k in (
        "packed", "wx_sections", "injection_apis", "ransomware_apis", "runtime_imports_only",
        "recovery_inhibition", "overlay_executable", "overlay_encrypted", "malformed",
        "unpacking_signs"))
    return found, d.get("detail") or "", [
        f"Section {s.get('name', '?')}: {s.get('raw_size', 0):,} bytes, {s.get('flags', '')}, entropy "
        f"{float(s.get('entropy') or 0):.2f}" for s in (d.get("sections") or [])[:12]]


def _script(d: Data) -> Answer:
    return bool(d.get("behaviour") or d.get("encoded") or len(d.get("obfuscation") or []) >= 2), \
        d.get("detail") or "", _listed("Addresses", d.get("urls"), 5)


def _shortcut(d: Data) -> Answer:
    signs = [text for texts in (d.get("signs") or {}).values() for text in texts]
    target = d.get("target")
    return bool(signs), f"It starts {target}." if target else "It names no file or program.", [
        *signs, *(d.get("notes") or []), *_listed("It also names", d.get("other_targets")),
        *([f"What it passes on: {d['arguments'][:300]}"] if d.get("arguments") else [])]


def _mail(d: Data) -> Answer:
    auth = d.get("auth") or {}
    found = bool(auth.get("failures") or any(d.get(k) for k in (
        "display_name_spoof", "reply_to_mismatch", "deceptive_links", "executable_attachments",
        "double_extension_attachments", "rtlo_attachments")) or _marked(d.get("attachment_results")))
    evidence = [f"Subject: {d['subject']}"] if d.get("subject") else []
    evidence += [f"Misleading link: {link}" for link in (d.get("deceptive_links") or [])[:4]]
    evidence += _members(d.get("attachment_results"))
    if auth.get("ignored_headers"):
        evidence.append(f"{auth['ignored_headers']} sender check(s) in the message were ignored: the "
                        "sender wrote them, not your mail server.")
    skipped = (d.get("attachments_skipped") or 0) + (d.get("not_scanned_budget") or 0)
    if skipped:
        evidence.append(f"{skipped} attachment(s) were not checked in depth.")
    return found, d.get("detail") or "", evidence


def _guard(d: Data) -> Answer:
    return bool(d.get("hidden_text_found") or d.get("injection_status", "none") != "none"), \
        d.get("detail") or "", [f"Hidden text: “{s[:160]}”"
                                for s in (d.get("hidden_text_snippets") or [])[:4]]


def _relationships(d: Data) -> Answer:
    if d.get("checked") is False:
        return None
    return bool(d.get("suspicious")), d.get("detail") or "", [
        f"{f.get('kind')}: {f.get('target', '')}" for f in (d.get("findings") or [])[:6]]


def _qr(d: Data) -> Answer:
    codes = [c for c in d.get("codes") or [] if c.get("is_url")]
    return any(c.get("suspicious_reasons") for c in codes), d.get("detail") or "", [
        f"{c.get('payload', '')} ({'; '.join(c.get('suspicious_reasons') or []) or 'ordinary link'})"
        for c in codes[:5]]


def _archive(d: Data) -> Answer:
    found = any(d.get(k) for k in ("zip_bomb", "zip_slip", "executable_members", "rtlo_members",
                                   "double_extension_members", "hidden_programs", "encrypted_unreadable")) \
        or _marked(d.get("member_results"))
    evidence = _members(d.get("member_results"))
    if d.get("not_scanned_budget"):
        evidence.append(f"{d['not_scanned_budget']} more were listed but not checked: an archive "
                        "has a limit.")
    return found, d.get("detail") or "", evidence


def _web(d: Data) -> Answer:
    return any(d.get(k) for k in ("smuggling", "payloads", "svg_active", "credential_form")) \
        or _marked(d.get("payload_results")), \
        d.get("detail") or "", [f"Sends the visitor to {url}" for url in (d.get("redirects") or [])[:4]] \
        + _members(d.get("payload_results"), 5)


def _embedded(d: Data) -> Answer:
    return any(d.get(k) for k in ("risky_members", "findings", "chm_shortcut", "msi_script_actions",
                                  "xll_addin", "encrypted")) or _marked(d.get("member_results")), \
        d.get("detail") or "", [
            *_listed("Starts", d.get("commands")), *_listed("Loads", d.get("remote_objects")),
            *_members(d.get("member_results"), 5)]


def _emulation(d: Data) -> Answer:
    return bool(d.get("urls") or d.get("commands")), d.get("detail") or "", [
        *(f"Fetched {u}" for u in (d.get("urls") or [])[:5]),
        *(f"Ran {c}" for c in (d.get("commands") or [])[:5])]


def _ml(d: Data) -> Answer:
    model = "built-in rules" if d.get("model") == "rules" else f"model {d.get('model')}"
    return d.get("label") == "suspicious", (
        f"{str(d.get('label', '?')).capitalize()}, probability {float(d.get('probability') or 0):.2f} "
        f"({model})."), list(d.get("indicators") or [])[:4]


def _llm(d: Data) -> Answer:
    text = ("It reads like a ransom note or a phishing message" if d.get("is_malicious")
            else "Nothing in the text reads like ransomware or phishing")
    return bool(d.get("is_malicious")), f"{text} (confidence {float(d.get('confidence') or 0):.2f}).", [
        *_listed("Suspicious", d.get("suspicious_elements")), *filter(None, [str(d.get("details") or "").strip()])]


def _virustotal(d: Data) -> Answer:
    if d.get("not_found") or not d.get("total_engines"):
        return False, d.get("details") or "VirusTotal does not know this file.", []
    hits = (d.get("malicious_detections") or 0) + (d.get("suspicious_detections") or 0)
    return hits > 0, f"{hits} of {d['total_engines']} antivirus programs flagged this file.", []


def _sandbox(d: Data) -> Answer:
    return bool(d.get("ransomware") or d.get("signatures")), d.get("detail") or d.get("status") or "", [
        *_listed("Ransomware behaviour", d.get("ransomware")),
        *(f"Contacted {h}" for h in (d.get("network_hosts") or [])[:5])]


# layer (engine/layers.py) -> where its answer is in scan_results, and who reads it
READERS: Dict[str, Tuple[str, Callable[[Data], Answer]]] = {
    "local-db": ("local_database", _local_db), "fuzzy": ("fuzzy_hash", _fuzzy),
    "macro": ("macro_analysis", _macro), "yara": ("yara", _yara),
    "integrity": ("file_integrity", _integrity), "elf": ("elf_analysis", _elf),
    "pe": ("pe_analysis", _pe), "script": ("script_analysis", _script),
    "shortcut": ("shortcut", _shortcut), "mail": ("mail", _mail),
    "prompt-guard": ("prompt_guard", _guard), "relationships": ("relationships", _relationships),
    "qr": ("qr_codes", _qr), "archive": ("archive", _archive), "web": ("web", _web),
    "embedded": ("embedded", _embedded), "emulation": ("emulation", _emulation),
    "ml": ("ml_classifier", _ml), "llm": ("chatgpt_analysis", _llm),
    "virustotal": ("virustotal", _virustotal), "sandbox": ("sandbox", _sandbox)}


def _why_not_run(provenance: Mapping[str, Any]) -> Dict[str, str]:
    """layer -> why it did not run on this file, from the result's provenance."""
    out: Dict[str, str] = {}
    for key, default in (("layers_failed", "It failed; the Logs page says why."),
                         ("layers_unavailable", "A program or library it needs is missing."),
                         ("layers_down", ""), ("layers_disabled", ""), ("layers_skipped", "")):
        for item in provenance.get(key) or []:
            name, why = ((item.get("layer"), item.get("reason")) if isinstance(item, dict)
                         else (item, ""))
            out.setdefault(str(name), str(why or default))
    return out


def _did_not_run(name: str, data: Data) -> bool:
    return (not data or data.get("available") is False or data.get("ran") is False
            or data.get("status") in ("error", "timeout")
            or (bool(data.get("error")) and name != "ml")    # without its model it uses rules
            or (name == "llm" and llm_skipped(data))
            or (name == "virustotal" and "not configured" in str(data.get("details"))))


def _finding(name: str, data: Data, read: Callable[[Data], Answer], why_not: str
             ) -> Optional[Finding]:
    """What one check says, or None when it is not for this kind of file."""
    check = CHECK_NAMES.get(name, name)
    answer = read(data) if data else None
    if answer is not None and answer[0]:                 # what was found is always shown
        return Finding(check, FOUND, safe_line(answer[1]), tuple(map(safe_line, answer[2])))
    if why_not or _did_not_run(name, data):
        return Finding(check, NOT_RUN, safe_line(why_not or data.get("error") or data.get("details")
                                                 or data.get("detail") or ""))
    if answer is None:
        return None
    return Finding(check, CLEAN, safe_line(answer[1]), tuple(map(safe_line, answer[2])))


def _found_before(kept: Data) -> List[Finding]:
    """What the scan of an archive or a message had found inside it when it failed."""
    if not kept.get("members"):
        return []
    n = int(kept.get("members_scanned") or 0)
    return [Finding("Files inside", FOUND, f"{count(n, 'file')} inside {'was' if n == 1 else 'were'} "
                    "checked before the scan failed.",
                    tuple(map(safe_line, _members(kept["members"]))))]


def findings(result: Mapping[str, Any]) -> List[Finding]:
    """One entry per check that applies to this kind of file: what was found first, then
    what found nothing, then what did not run."""
    answers = result.get("scan_results") or {}
    provenance = result.get("provenance") or {}
    if result.get("scan_status") == "failed":            # no check has an answer
        return _found_before(answers.get("partial_evidence") or {})
    why_not = _why_not_run(provenance)
    made = [_finding(name, answers.get(key) or {}, read, why_not.get(name, ""))
            for name, (key, read) in READERS.items() if answers.get(key) or name in why_not]
    out = [f for f in made if f is not None]
    for name, data in answers.items():
        if name.startswith(PLUGIN_PREFIX):
            level = str(data.get("level") or "none")
            out.append(Finding(safe_line(name[len(PLUGIN_PREFIX):]),
                               CLEAN if level == "none" else FOUND, safe_line(f"Level: {level}"),
                               tuple(safe_line(r) for r in data.get("reasons") or [])))
    order = (FOUND, CLEAN, NOT_RUN)
    return sorted(out, key=lambda f: order.index(f.state))


def findings_summary(found: Sequence[Finding]) -> str:
    """'3 checks found something, 7 found nothing, 5 did not run'."""
    parts: List[str] = []
    for state, words in ((FOUND, "found something"), (CLEAN, "found nothing"),
                         (NOT_RUN, "did not run")):
        n = sum(1 for f in found if f.state == state)
        if n:
            parts.append(f"{n if parts else count(n, 'check')} {words}")
    return ", ".join(parts) or "Nothing was recorded"
