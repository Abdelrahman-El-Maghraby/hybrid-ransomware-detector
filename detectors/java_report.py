"""Bounded explanations of static JVM evidence for text and JSON reports.

The archive owns the points for the packaged program. An instruction,
an unresolved operation and a connected path provide different reasons
to investigate. No part of this formatter changes the score.
"""
from __future__ import annotations

from typing import Any, Dict, List

from .relationship_scanner import defang

Record = Dict[str, Any]

_BEHAVIOUR = {
    "download and launch": "network data is written to a file passed to a launcher",
    "remote command": "a command line comes from the network",
    "decoded launch": "decoded or decrypted bytes are written to a file passed to a launcher",
    "decoded code loading": "decoded or decrypted bytes go to a code loader",
    "downloaded code loading": "a class loader or a script engine takes code from the network",
    "hidden Java name": "the name of a class or a method of Java is put together from hidden parts",
    "bulk encryption": "an enumerated item is encrypted and the original is moved or removed",
    "hidden shell": "a shell command uses a hidden or encoded option",
    "persistence": "a write targets a startup location",
    "embedded launch": "a packaged resource goes to a launcher or loader",
}
_UNKNOWN_START = {
    "manifest": "The JAR manifest could not be read, so it is not known what Java starts.",
    "class": "The class that Java starts could not be unpacked.",
    "elsewhere": "The class that Java starts is not in this file, and the manifest names other files.",
}
_ABILITIES = {
    "process": "Can start programs",
    "native": "Can load native code",
    "script": "Can evaluate scripts",
    "code loading": "Can load classes",
    "reflection": "Uses indirect lookup or reflection",
    "dynamic dispatch": "Call target chosen at runtime",
    "download": "Can access network input",
    "network send": "Can send network data",
    "file enumeration": "Can list files",
    "file output": "Can write files",
    "cipher": "Uses a cipher API",
}


def _caller(site: Record) -> str:
    return str(site["class"]) + ("." + site["method"] if site.get("method") else "")


def _path(site: Record) -> str:
    kind = site["kind"]
    description = _BEHAVIOUR[kind]
    if kind == "embedded launch" and site.get("member_identified") is False:
        description = "a resource reaches a launcher or loader, but the member is unknown"
    lead = {"reachable": "Dangerous behaviour found in code",
            "possible": "Possible behaviour with an unresolved path",
            "instruction": "Instructions with no path from a known entry"}[site["level"]]
    previous = [site[k]["target"] for k in ("source", "via") if k in site]
    steps = (" after " + " and ".join(previous)) if previous else ""
    return f"{lead} in {_caller(site)} via {site['target']}{steps} ({description})."


def _ability(site: Record, actions: List[Record]) -> str:
    caller, target = _caller(site), site["target"]
    if site["level"] == "reference":
        return f"{caller} names {target} (reference only, no call instruction found)."
    if site["level"] == "instruction":
        return f"{caller} calls {target} with no path from a known entry."
    kind = site["capability"]
    description = _ABILITIES[kind]
    if site["level"] == "possible":
        description = f"Possible call on an unresolved path ({description.lower()})"
    detail = ""
    if kind in ("process", "native", "code loading", "script", "download", "network send", "reflection"):
        action = next((a for a in actions if a["kind"] == kind and a["class"] == site["class"]
                       and a["method"] == site["method"] and a["offset"] == site["offset"]
                       and a["target"] == target), {})
        if action.get("value"):
            target_name = action["value"]
            detail = " targeting " + (defang(target_name) if kind in ("download", "network send") else target_name)
            if not action.get("resolved"):
                detail += " with unknown arguments"
        elif action and not action.get("resolved") and kind != "reflection":
            detail = " with an unknown target"
        other = next((a for a in actions if a["kind"] == kind and a["level"] in ("possible", "reachable")
                      and not a["resolved"] and a != action), None)
        if other and (not action or action.get("resolved")):
            detail += f". Another target is unknown in {_caller(other)} via {other['target']}"
    return f"{description} in {caller} via {target}{detail}."


def _coverage(java: Record, archive: Record) -> List[str]:
    checked, total = java["checked"], java["class_count"]
    counts = f"{checked} of {total} classes inspected" if total else "no class records inspected"
    lines = []
    if java.get("stop"):
        where = " at " + java["failed_class"] if java.get("failed_class") else ""
        lines.append(f"Java code could not be read completely ({java['stop']}{where}, {counts}).")
    if "deep_scanned" in archive:
        skipped = archive["skipped_members"]
        unscanned = max(0, archive["member_count"] - archive["deep_scanned"])
        if skipped or unscanned:
            count = skipped + unscanned
            noun = "member" if count == 1 else "members"
            lines.append(f"Archive could not be read completely ({count} {noun} outside the general scan, "
                         f"{counts}).")
        elif java.get("limited") and not lines:
            lines.append(f"Archive could not be read completely ({counts}).")
        incomplete = sum(m.get("scan_status") not in ("complete", "unsupported")
                         for m in archive.get("member_results", []))
        if incomplete:
            noun = "scan" if incomplete == 1 else "scans"
            lines.append(f"Archive has {incomplete} incomplete member {noun} ({counts}).")
    return lines


def explain(java: Record, archive: Record, simple: bool, quiet: bool = False) -> List[str]:
    """Use only the bounded, sanitized witnesses produced by the reader."""
    entry = java.get("main_class")
    if simple:
        return [f"Java entry {entry}.main only returns or prints a fixed line."]
    if entry:
        summary = f"Declared entry {entry}.main."
    elif quiet:
        code = f"none of its {java['class_count']} class(es) names" if java["class_count"] else "it holds no class that names"
        summary = (f"Java library: opening it starts nothing, and {code} a way to start a program or to load code. "
                   "The scripts in its folders were scanned without a finding.")
    elif archive.get("executable_members"):
        summary = "Packaged program or script with no declared Java entry identified."
    else:
        summary = "No declared Java entry identified."
    if java.get("start_unknown"):
        summary += " " + _UNKNOWN_START[java["start_unknown"]]
    if "deep_scanned" not in archive:
        summary += " The general member scan is still pending."
    paths = java.get("flows", []) + java.get("resource_paths", [])
    lines = [_path(p) for level in ("reachable", "possible", "instruction") for p in paths if p["level"] == level]
    if java.get("unread"):
        lines.append("Code that can start programs or load other code could not be read to its end.")
    coverage = _coverage(java, archive)
    if java.get("stop"):
        lines.extend(coverage)
    evidence = {item["capability"]: item for item in java.get("evidence", [])}
    # Keep potential launches visible even with many lower-impact calls.
    # Each capability already has its strongest available witness.
    sites = [evidence[k] for levels in (("reachable", "possible"), ("instruction",), ("reference",))
             for k in _ABILITIES if k in evidence and evidence[k]["level"] in levels]
    lines.extend(_ability(s, java.get("actions", [])) for s in sites[:5])
    for problem in java.get("unknown_sites", []):
        if problem["reason"] in ("reflection", "missing implementation", "dynamic dispatch", "native"):
            lines.append(f"Could not resolve the call from {_caller(problem)} to {problem['target']}.")
            break
    if lines:
        lines[0] = summary + " " + lines[0]
    else:
        lines.append(summary)
    if not java.get("stop"):
        lines.extend(coverage)
    return lines
