#!/usr/bin/env python3
"""SBOMs and a CVE scan of them, for the server image and the lock files.

    # a CycloneDX SBOM of the image's Debian packages
    python tools/sbom_scan.py deb-sbom --dpkg packages.txt --os-release os-release -o deb.cdx.json
    # look every component of one or more CycloneDX SBOMs up in OSV (osv.dev)
    python tools/sbom_scan.py scan deb.cdx.json python.cdx.json --report report.md --fail-on fixable

`packages.txt` is `dpkg-query -W -f '${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\n'`
run in the image. Python SBOMs come from cyclonedx-py (requirements-sbom.lock).

The scan asks OSV's batch API which known vulnerabilities affect each
component's exact version (PyPI by name, Debian by source package in the image's
release, e.g. Debian:12), then reads each vulnerability once to see whether a
fixed version exists. `--fail-on`:
  fixable  (default) fail when a vulnerability has a fixed version: the pin or
           the base image digest can be moved to it;
  any      fail on every known vulnerability (Debian lists many unfixed, low ones);
  none     report only.
Only names and versions of public packages are sent to osv.dev.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import parse_qs, unquote

OSV = "https://api.osv.dev/v1"
BATCH = 1000
Fetch = Callable[[str, Optional[Dict[str, Any]]], Dict[str, Any]]


def http_json(url: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "aegis-sentinel-sbom-scan"})
    with urllib.request.urlopen(req, timeout=60) as resp:  # nosec B310
        result: Dict[str, Any] = json.load(resp)
        return result


# ---------------------------------------------------------------- SBOM of Debian packages
def os_release(text: str) -> Dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip().strip('"')
    return out


def deb_sbom(dpkg_lines: Iterable[str], release: Dict[str, str]) -> Dict[str, Any]:
    distro = f"{release.get('ID', 'debian')}-{release.get('VERSION_ID', '')}"
    components = []
    for line in dpkg_lines:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 2 or not parts[0]:
            continue
        name, version = parts[0], parts[1]
        src = parts[2] if len(parts) > 2 and parts[2] else name
        src_version = parts[3] if len(parts) > 3 and parts[3] else version
        components.append({
            "type": "library", "name": name, "version": version,
            "purl": f"pkg:deb/debian/{name}@{version}?distro={distro}&upstream={src}",
            "properties": [{"name": "aegis:deb:source", "value": src},
                           {"name": "aegis:deb:source-version", "value": src_version}],
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "container", "name": "aegis-sentinel server image",
                                       "properties": [{"name": "aegis:os", "value": distro}]}},
            "components": components}


# ---------------------------------------------------------------- what to ask OSV
@dataclass(frozen=True)
class Query:
    ecosystem: str
    name: str
    version: str


@dataclass
class Finding:
    query: Query
    vuln_id: str
    summary: str = ""
    fixed: List[str] = field(default_factory=list)
    components: List[str] = field(default_factory=list)


def queries_from_sbom(sbom: Dict[str, Any]) -> Dict[Query, List[str]]:
    """OSV queries and, for each, the components (name@version) it covers."""
    out: Dict[Query, List[str]] = {}
    for comp in sbom.get("components", []) or []:
        purl = comp.get("purl") or ""
        q = _query(purl, {p.get("name"): p.get("value") for p in comp.get("properties", []) or []})
        if q:
            out.setdefault(q, []).append(f"{comp.get('name')}@{comp.get('version')}")
    return out


def _query(purl: str, props: Dict[str, Any]) -> Optional[Query]:
    if not purl.startswith("pkg:"):
        return None
    head, _, qualifiers = purl[4:].partition("?")
    kind, _, rest = head.partition("/")
    path, _, version = rest.rpartition("@")
    name = unquote(path.split("/")[-1])
    version = unquote(version)
    if not name or not version:
        return None
    if kind == "pypi":
        return Query("PyPI", name.lower().replace("_", "-"), version)
    if kind == "deb":
        qs = {k: v[0] for k, v in parse_qs(qualifiers).items()}
        distro = qs.get("distro", "")
        if not distro.startswith("debian-"):
            return None
        major = distro.split("-", 1)[1].split(".")[0]
        src = props.get("aegis:deb:source") or qs.get("upstream") or name
        return Query(f"Debian:{major}", src, props.get("aegis:deb:source-version") or version)
    return None


def _fixed_versions(vuln: Dict[str, Any], q: Query) -> List[str]:
    fixed = []
    for aff in vuln.get("affected", []) or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != q.ecosystem or \
                pkg.get("name", "").lower().replace("_", "-") != q.name.lower():
            continue
        for rng in aff.get("ranges", []) or []:
            fixed += [e["fixed"] for e in rng.get("events", []) or [] if "fixed" in e]
    return sorted(set(fixed))


def scan(queries: Dict[Query, List[str]], fetch: Fetch = http_json) -> List[Finding]:
    keys = sorted(queries, key=lambda q: (q.ecosystem, q.name, q.version))
    findings: List[Finding] = []
    details: Dict[str, Dict[str, Any]] = {}
    for start in range(0, len(keys), BATCH):
        chunk = keys[start:start + BATCH]
        body = {"queries": [{"package": {"ecosystem": q.ecosystem, "name": q.name},
                             "version": q.version} for q in chunk]}
        results = fetch(f"{OSV}/querybatch", body).get("results", [])
        if len(results) != len(chunk):
            raise RuntimeError(f"OSV answered {len(results)} results for {len(chunk)} queries")
        for q, res in zip(chunk, results):
            if res.get("next_page_token"):
                raise RuntimeError(f"OSV has more results than one page for {q}")
            for v in res.get("vulns", []) or []:
                vid = v["id"]
                if vid not in details:
                    details[vid] = fetch(f"{OSV}/vulns/{vid}", None)
                d = details[vid]
                findings.append(Finding(q, vid, (d.get("summary") or "")[:120],
                                        _fixed_versions(d, q), sorted(queries[q])))
    return findings


def report(findings: List[Finding], scanned: int) -> str:
    fixable = [f for f in findings if f.fixed]
    lines = ["# SBOM vulnerability scan (osv.dev)", "",
             f"{scanned} package versions looked up; {len(findings)} known vulnerabilities, "
             f"{len(fixable)} with a fixed version.", ""]
    if findings:
        lines += ["| Ecosystem | Package | Version | Vulnerability | Fixed in | Summary |",
                  "|---|---|---|---|---|---|"]
        for f in sorted(findings, key=lambda f: (not f.fixed, f.query.ecosystem, f.query.name, f.vuln_id)):
            lines.append(f"| {f.query.ecosystem} | {f.query.name} | {f.query.version} | {f.vuln_id} | "
                         f"{', '.join(f.fixed) or 'not fixed'} | {f.summary.replace('|', '/')} |")
    return "\n".join(lines) + "\n"


def failed(findings: List[Finding], policy: str) -> bool:
    if policy == "none":
        return False
    if policy == "any":
        return bool(findings)
    return any(f.fixed for f in findings)


def main(argv: Optional[List[str]] = None, fetch: Fetch = http_json) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    d = sub.add_parser("deb-sbom", help="CycloneDX SBOM from a dpkg-query list")
    d.add_argument("--dpkg", type=Path, required=True)
    d.add_argument("--os-release", type=Path, required=True)
    d.add_argument("-o", "--output", type=Path, required=True)
    s = sub.add_parser("scan", help="look the SBOM components up in OSV")
    s.add_argument("sboms", type=Path, nargs="+")
    s.add_argument("--report", type=Path)
    s.add_argument("--fail-on", choices=["fixable", "any", "none"], default="fixable")
    args = ap.parse_args(argv)
    if args.command == "deb-sbom":
        bom = deb_sbom(args.dpkg.read_text(encoding="utf-8").splitlines(),
                       os_release(args.os_release.read_text(encoding="utf-8")))
        args.output.write_text(json.dumps(bom, indent=1) + "\n", encoding="utf-8")
        print(f"{len(bom['components'])} Debian packages -> {args.output}")
        return 0
    queries: Dict[Query, List[str]] = {}
    for path in args.sboms:
        for q, comps in queries_from_sbom(json.loads(path.read_text(encoding="utf-8"))).items():
            queries.setdefault(q, []).extend(comps)
    findings = scan(queries, fetch)
    text = report(findings, len(queries))
    if args.report:
        args.report.write_text(text, encoding="utf-8")
    print(text)
    return 1 if failed(findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
