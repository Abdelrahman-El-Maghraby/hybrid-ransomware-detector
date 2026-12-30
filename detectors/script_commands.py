"""
What the commands in a script do.

script_markers.py knows objects and functions by their names. The programs of the system have
ordinary uses too, so a command is found by the name of its program and judged by what the
program is told:

    vssadmin delete shadows /all              deletes every restore point
    vssadmin delete shadows /for=d: /oldest   makes room for a new one

The words may be quoted or stand in a list (`-ArgumentList 'delete','shadows'`). A file that a
command downloads or unpacks is followed to the command that starts it (saved_files.py). The
text is the script as it is written and as Windows reads it (script_spelling.py). Nothing is run.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Dict, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple

from .saved_files import SHARE, UNNAMED, WEB_FOLDER, SavedFiles, end_of, loose
from .script_markers import need_of, put_together

MAX_TOLD = 400                           # characters after the program that are looked at
MAX_BEFORE = 600                         # and before it, in the same line
MAX_USES = 50_000                        # of all programs in one script

Words = Tuple[Tuple[str, ...], ...]      # one of each group stands in the script


class _Rule(NamedTuple):
    does: str                            # categories, with a space between them
    label: str
    told: Tuple[str, ...] = ()           # patterns: all of them must be in what it is told
    unless: str = ""                     # a pattern that makes the command an ordinary one
    after: str = ""                      # a pattern that must stand before it in the line
    line: bool = False                   # look past | and & too: who gets the answer counts
    saves: str = ""                      # the category it gets once the file it saves is started


_NO = r"[ :=]+(?:\$?false|0)\b"
_WEB = r"https?://"
_EVASION, _OFF = "defence_evasion", "defence_evasion protection_off"
_DEFENDER = (r"(?:windefend|wdnissvc|wdnisdrv|wdfilter|wdboot|sense|securityhealthservice|wscsvc|mssecflt"
             r"|(?:windows|microsoft) defender(?! firewall)|security center)\b")
_BY_ITSELF = r"(?:windefend|wscsvc)\b"     # these start with Windows, the others when they are needed
_STOPPED, _FIREWALL = "Defender service stopped", "firewall switched off"
_SERVICES = ((_OFF, _STOPPED, _DEFENDER), (_EVASION, _FIREWALL, r"(?:mpssvc|bfe|windows (?:defender )?firewall)\b"))
# Backup programs stop these too, and start them again: only switching them off counts.
_COPIES, _FOR_COPIES = r"(?:vss|swprv|sdrsvc|wbengine)\b", "service for restore points switched off"
_RIVALS = (r"\b(?:sophos|eset|kaspersky|mcafee|trellix|symantec|norton|bitdefender|malwarebytes|trend micro|avast|avg"
           r"|webroot|carbon black|crowdstrike|sentinel ?(?:one|agent)|cylance|cortex xdr|f-secure|withsecure)\b")
# Two kinds of backup files; clean-up scripts delete the old ones of one kind.
_KIND = r"\*\.(?:vhd|bac|wbcat|bkf|dsk|vbk|vib|vbm|tib)|\bbackup\*?\.\*"
_BACKUPS = rf"(?P<kind>{_KIND}).{{0,300}}(?!(?P=kind))(?:{_KIND})"
_AGAIN = r"\bfor (?:/l|\$)|\bwhile\b|\d ?\.\. ?\d"       # one after the other, until none is left
# What runs the text that a pipe brings, and not `cmd /c findstr x`, which reads it.
_CONSOLE = (r"(?:iex\b|cmd(?:\.exe)?(?![\w.-])(?!(?: ?/[^ckr /][^ /]{0,20}){0,5} ?/[ckr] ?[^ &|;])"
            r"|p(?:owershell|wsh)(?:\.exe)?(?=(?: -\w+| bypass| hidden)* ?(?:-(?: |\Z)|\Z|[&|;])))")
_PYTHON = r"python3?\b(?! -\w{0,6}m\b| -\w{0,6}c\b(?!.{0,80}\bexec\b)| [\w./$~])"
_TOOLS = r"(cmd|powershell|certutil|mshta|wscript|cscript|rundll32|regsvr32|curl)"


def _value(name: str, data: str) -> str:
    """A registry value that is given this number, in the spellings of reg, PowerShell and VBScript."""
    return (rf"(?:{name}\b.{{0,200}} (?:0x)?0{{0,8}}{data}(?= |\Z)"
            rf"|(?:/d|-value) (?:0x)?0{{0,8}}{data} .{{0,200}}{name}\b)")


def _stopped(*told: str) -> Tuple[_Rule, ...]:
    """Stopping a service that protects; NAME stands for it in what the command is told."""
    return tuple(_Rule(does, label, tuple(part.replace("NAME", names) for part in told))
                 for does, label, names in _SERVICES)


def _registry(*first: str) -> Tuple[_Rule, ...]:
    """What a script writes into the registry; `first`: what it must be told besides."""
    def rule(does: str, label: str, *told: str) -> _Rule:
        return _Rule(does, label, first + told)
    off = "Defender switched off in the registry"
    return (
        rule(_OFF, off, _value(r"disable(?:antispyware|antivirus|realtimemonitoring|behaviormonitoring|ioavprotection"
                               r"|onaccessprotection|scanonrealtimeenable|blockatfirstseen)", "1")),
        rule(_OFF, off, r"windows defender\\features", _value("tamperprotection", "[04]")),
        *_stopped(*first, r"\\services\\NAME", _value(r"\bstart", "4")),
        rule(_OFF, off, rf"\\services\\{_BY_ITSELF}", _value(r"\bstart", "3")),
        rule(_EVASION, "Defender exclusion added", r"windows defender\\exclusions\\"),
        rule(_EVASION, "User Account Control switched off",
             _value("(?:enablelua|consentpromptbehavioradmin)", "0")),
        rule(_OFF, _NO_QUESTION, r"\\classes\\(?:ms-settings|mscfile|appx\w{10,60})\\shell\\open"
                                 r"|(?:hkcu|hkey_current_user):?\\software\\classes\\(?:exefile|folder)\\shell\\"),
        rule(_OFF, _NO_QUESTION, r"(?:hkcu|hkey_current_user):?\\environment\b",
             r"(?:/v|-name|\\environment)[ \\]windir\b"),
        rule(_EVASION, _FIREWALL, _value("enablefirewall", "0")),
        rule(_EVASION, "Task Manager or the registry editor switched off",
             _value("disable(?:taskmgr|registrytools)", "[12]")),
        rule(_EVASION, "macro warnings of Office switched off", r"\\security\b",
             _value("(?:vbawarnings|accessvbom|disable(?:internetfiles|attache?ments|unsafelocations)inpv)", "1")),
        rule(_EVASION, _NO_RESTORE, r"\\systemrestore\b", _value("disable(?:sr|config)", "1")),
        rule(_EVASION, "script checks switched off",
             _value("(?:amsienable|enablescriptblocklogging|enablemodulelogging)", "0")),
        rule("credential_theft", "makes Windows keep readable passwords", _value("uselogoncredential", "1")),
        rule("persistence", "starts instead of another program",
             r"(?:image file execution options|silentprocessexit)\\", r"\b(?:debugger|monitorprocess)\b"),
        # not the value that Windows itself has there
        rule("persistence", "starts with the desktop", r"\\winlogon\b",
             r"\b(?:shell|userinit)\b(?!\.exe|.{0,60} (?:explorer|[^ ]{0,60}userinit)\.exe(?:\Z| [/-]))"),
        rule("persistence", "starts at logon",
             r"\buserinitmprlogonscript\b|\\policies\\explorer\\run\b"
             r"|\\active setup\\installed components\\.{0,200}\bstubpath\b"
             r"|\\windows nt\\currentversion\\windows(?:\\| |.{0,300} (?:/v|-name) )(?:load|run)\b"),
        rule("persistence", "starts with every command window", r"\\command processor\b.{0,40}\bautorun\b"),
        rule("persistence", "loaded into every program", r"\bappinit_dlls\b", r"\.dll\b"),
    )


_NO_RESTORE = "System Restore switched off"
_NO_QUESTION = "User Account Control bypassed"
_FETCH = "Invoke-WebRequest / Invoke-RestMethod"
_LAUNCH = "LOLBin launcher (mshta / rundll32 / regsvr32)"
_SHADOWS = "shadow copies deleted"
_ANSWER = "runs what a server answers"
_UNPACKED = "writes a file from its own data"
_BY_A_TOOL = "download by a tool of Windows"
_DETOUR = "starts a program by a detour"
_SCAN = "scheduled scan of Defender switched off"
_PASSWORDS = "copies the passwords that Windows keeps"
# An address, or a switch for one or for the file: the address may be known only while it runs.
_FETCH_TOOL = "curl / wget to a URL"
_FETCHES = rf"{_WEB}| (?:-\w{{0,6}}o|--output(?:-document)?|-out\w{{1,4}}|-uri) "
# for /f %i in ('curl ...') do %i
_DONE = r"\bdo (?:@|call |start |cmd(?:\.exe)? /c )*%%?~?\w(?= |\Z)"
_AMSI = r"\\microsoft\\amsi\\providers\b"
_DELETED = (
    _Rule("recovery", "backup files deleted", (r"/s\b|-r", _BACKUPS)),
    # Get-ChildItem C:\ -Recurse -Include *.vhd,*.bac | Remove-Item; not the ones of last month
    _Rule("recovery", "backup files deleted",
          after=rf"\A(?=.* -r)(?!.*(?:adddays|lastwritetime|creationtime| -skip\b)).*?{_BACKUPS}"))

# What runs the text that a pipe brings on macOS and Linux.
_INTERPRETER = r"(?:(?:ba|z|da|k)?sh|python3?|perl|ruby|osascript)\b"
_SUDO = r"(?:sudo (?:-\w+ (?:\w+ )?)?)?"
_PIPED = (rf"\| ?{_SUDO}(?:/bin/|/usr/bin/)?(?:(?:env|exec|nohup|busybox) )?(?:"
          rf"(?:ba|z|da|k)?sh\b(?! -\w{{0,6}}c\b| [\w./$~])|{_PYTHON}"
          r"|(?:perl|ruby|osascript)\b(?! -\w{0,6}[enp]\b| [\w./$~]))")

_WINDOWS: Dict[str, Sequence[_Rule]] = {
    # Password-protect AND remove the originals in the same command.
    "rar winrar": (
        _Rule("destructive_encryption", "password archive removes original files",
              (r"\A\s*a\b", r"(?:^| )-h?p(?!-)", r"(?:^| )-d[fw]\b")),
        _Rule("destructive_encryption", "moves files to a password archive",
              (r"\A\s*m\b", r"(?:^| )-h?p(?!-)"))),
    # ------------------------------------------------ restore points, backups, start-up repair
    "vssadmin": (
        # not `>c:/oldest` or `# /oldest`
        _Rule("recovery", _SHADOWS, ("delete shadows",), unless=r"shadows\b(?!.* /all\b)[^>#]* /oldest\b"),
        _Rule("recovery", _SHADOWS, ("delete shadows",), after=_AGAIN),
        # Windows deletes the copies that no longer fit; administrators give it room.
        _Rule("recovery", "room for shadow copies cut down",
              ("resize shadowstorage", r"/maxsize= ?(?:\d{1,3}mb|[12]gb|[1-3]%)"))),
    "wmic": (
        _Rule("recovery", _SHADOWS, ("shadowcopy", r"\bdelete\b|/nointeractive")),
        _Rule("execute", "WMI process creation", (r"process .{0,100}call create",)),
        _Rule("download execute", _ANSWER, (rf"/format: ?{_WEB}",)),
        _Rule(_EVASION, "Defender exclusion added", ("msft_mppreference", "call (?:add|set)")),
        _Rule(_EVASION, "virus protection uninstalled", (r"\bproduct\b", _RIVALS, r"\buninstall\b"))),
    "wbadmin": (
        _Rule("recovery", "backup catalogue deleted", ("delete catalog",)),
        _Rule("recovery", "backups deleted", ("delete (?:systemstate)?backup",),
              unless=r"backup\b[^>#]* -(?:keepversions: ?[1-9]|version:|deleteoldest)"),
        _Rule("recovery", "backups deleted", ("delete (?:systemstate)?backup",), after=_AGAIN)),
    "bcdedit": (
        _Rule("recovery", "boot recovery disabled", (r"recoveryenabled (?:no|off|false|0)\b",)),
        _Rule("recovery", "boot recovery disabled", ("bootstatuspolicy ignoreallfailures",))),
    "del erase rm": _DELETED,
    "remove-item ri": (*_DELETED, _Rule(_EVASION, "AMSI switched off", (_AMSI,))),
    "disable-computerrestore": (_Rule(_EVASION, _NO_RESTORE),),
    # ------------------------------------------------ Defender, the firewall, logs
    "set-mppreference add-mppreference": (
        _Rule(_OFF, "Defender real-time protection disabled",
              (r"-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|blockatfirstseen"
               rf"|intrusionpreventionsystem|archivescanning)(?!{_NO})",)),
        _Rule(_EVASION, "Defender exclusion added", (r"-exclusion(?:path|process|extension|ipaddress)",)),
        _Rule(_EVASION, "Defender lets threats be", (
            r"threat(?:id)?defaultaction(?:_actions)?[ :=]+(?:allow|noaction|6|9)\b",)),
        _Rule(_EVASION, "folder protection switched off", (r"-enablecontrolledfolderaccess[ :=]+(?:disabled|0)\b",))),
    "sc": (*_stopped(r"\b(?:stop|delete|pause) NAME"),
           *_stopped(r"\bconfig NAME", "start= ?disabled"),
           _Rule(_OFF, _STOPPED, (rf"\bconfig {_BY_ITSELF}", "start= ?demand")),
           _Rule(_EVASION, _FOR_COPIES, (rf"\bconfig {_COPIES}", "start= ?disabled"))),
    "net net1": (
        *_stopped(r"\A stop NAME"),
        _Rule("download", "a web folder as a drive",
              (rf"\A use\b.{{0,100}}(?:{_WEB}|@(?:ssl|\d{{2,5}})\b|davwwwroot)",), saves="download")),
    "stop-service": _stopped(r"\bNAME"),
    "set-service": (*_stopped(r"\bNAME", r"-startuptype[ :]+disabled|-status[ :]+stopped"),
                    _Rule(_OFF, _STOPPED, (rf"\b{_BY_ITSELF}", r"-startuptype[ :]+manual")),
                    _Rule(_EVASION, _FOR_COPIES, (rf"\b{_COPIES}", r"-startuptype[ :]+disabled"))),
    "taskkill stop-process": (
        _Rule(_OFF, _STOPPED, (r"\b(?:msmpeng|mssense|securityhealthservice)\b",)),),
    "dism": (_Rule(_OFF, "Defender removed", ("/disable-feature", "windows-defender")),),
    "uninstall-windowsfeature remove-windowsfeature disable-windowsoptionalfeature": (
        _Rule(_OFF, "Defender removed", ("windows-defender",)),),
    "fltmc": (_Rule(_EVASION, "watching driver unloaded", (r"\A unload\b",)),),
    "netsh": (
        _Rule(_EVASION, _FIREWALL, (r"advfirewall set \w+ state off",)),
        _Rule(_EVASION, _FIREWALL, (r"firewall set opmode (?:mode= ?)?disable",))),
    "set-netfirewallprofile": (_Rule(_EVASION, _FIREWALL, (rf"-enabled{_NO}",)),),
    "fsutil": (_Rule(_EVASION, "change journal deleted", ("usn deletejournal",)),),
    "auditpol": (_Rule(_EVASION, "audit log switched off",
                       (r"/clear\b|/remove /allusers\b|/category:\*.{0,60}/success:disable",)),),
    "copy xcopy copy-item cp": (
        _Rule(_EVASION, "a tool of Windows copied under another name", (
            rf"\\{_TOOLS}\.exe (?:-\w+ )*(?![^ ]{{0,200}}\b\1\.exe(?:\.(?:bak|old|orig|org|backup))?(?: |\Z))"
            r"[^ ]{1,200}\.[a-z]\w{0,3}(?= |\Z)",)),
        _Rule("persistence", "starts from the logon screen",
              (r"\\cmd\.exe .{0,200}\\(?:sethc|utilman|osk|magnify|narrator)\.exe",))),
    "reg": (*_registry(r"\A add\b"), _Rule(_EVASION, "AMSI switched off", (r"\A delete\b", _AMSI)),
            _Rule("credential_theft", _PASSWORDS,
                  (r"\A (?:save|export) (?:hklm|hkey_local_machine)\\(?:sam|security)\b",))),
    "set-itemproperty new-itemproperty sp regwrite setvalue setdwordvalue setstringvalue": _registry(),
    "setx": (_Rule(_OFF, _NO_QUESTION, (r"\A windir\b",)),),
    # ------------------------------------------------ downloads
    "curl wget": (
        _Rule("download", _FETCH_TOOL, (_FETCHES,), saves="download"),
        _Rule("download execute", _ANSWER, (rf"{_WEB}.{{0,300}}\| ?(?:{_CONSOLE}|{_PYTHON})",), line=True),
        _Rule("download execute", _ANSWER, (rf"{_WEB}.{{0,300}}{_DONE}",), after=r"\bfor /f\b", line=True),
        # programs for Node.js run commands of macOS and Linux too
        _Rule("download execute", _ANSWER, (rf"{UNNAMED}.{{0,300}}{_PIPED}",), line=True)),
    "iwr irm": (
        _Rule("download", _FETCH, (_FETCHES,), saves="download"),
        _Rule("download execute", _ANSWER, (r"\A (?:-\w+ )*\$[\w:]+ ?\| ?iex\b",), line=True),
        _Rule("download execute", _ANSWER, (r"\A (?:-\w+ )*\$\w",), after=r"\b(?:iex|invoke-expression) \Z")),
    "invoke-webrequest invoke-restmethod": (_Rule("download", _FETCH, saves="download"),),
    "start-bitstransfer": (_Rule("download", "BITS transfer", saves="download"),),
    "bitsadmin": (
        _Rule("download", "BITS transfer", ("/(?:transfer|addfile)",), saves="download"),
        _Rule("execute persistence", "starts a program once a download ends", ("/setnotifycmdline",))),
    "certutil": (
        # `certutil -urlcache * delete` empties the cache.
        _Rule("download", "certutil download", ("[-/](?:urlcache|verifyctl)",), unless=r"\bdelete\b", saves="download"),
        _Rule("", _UNPACKED, (r"[-/]decode(?:hex)?\b",), saves="unpack")),
    "certreq": (_Rule("download", _BY_A_TOOL, ("-post", _WEB), saves="download"),),
    "mpcmdrun": (_Rule("download", _BY_A_TOOL, ("-downloadfile",), saves="download"),),
    "desktopimgdownldr imewdbld ieexec presentationhost configsecuritypolicy msohtmed": (
        _Rule("download", _BY_A_TOOL, (_WEB,)),),
    "finger": (
        _Rule("download execute", _ANSWER, (rf"@[\w.-]{{1,200}} ?\| ?{_CONSOLE}",), line=True),
        _Rule("download execute", _ANSWER, (r"@[\w.-]",), after=r"\bfor /f\b")),
    "nslookup resolve-dnsname": (
        _Rule("download execute", _ANSWER, (rf"\btxt\b.{{0,200}}\| ?{_CONSOLE}",), line=True),
        _Rule("download execute", _ANSWER, (r"\btxt\b",), after=r"\b(?:iex|invoke-expression)\b| \. \Z")),
    # What a method writes; the file counts once something starts it.
    "downloadfile downloadfileasync": (_Rule("", "WebClient download", saves="download"),),
    "savetofile writeallbytes": (_Rule("", _UNPACKED, saves="unpack"),),
    # ------------------------------------------------ programs that start another
    "msiexec": (
        _Rule("download", "installs a package from an address", (rf"[-/](?:i|a|package) ?{_WEB}",)),
        _Rule("download execute", "installs a package from an address", (rf"[-/](?:i|a|package) ?{UNNAMED}",))),
    "mshta": (
        _Rule("execute", _LAUNCH, (r"https?://|javascript:|vbscript:|about:|\\\\[\w.-]|\.dll\b",)),
        _Rule("download", "runs a page from an address", (rf"{_WEB}|{SHARE}",))),
    "rundll32": (
        _Rule("execute", _LAUNCH, (r"https?://|\.dll\b|(?:java|vb)script:|/i:|scrobj|\A \\\\[\w.-]",)),
        _Rule("download", "runs a library from a server", (rf"(?:\A|control_rundll\w?) {SHARE}",))),
    "regsvr32": (
        _Rule("execute", _LAUNCH, (r"https?://|\.dll\b|javascript:|/i:|scrobj",)),
        _Rule("download", "runs a script from an address", (rf"/i: ?{_WEB}",))),
    "schtasks": (
        _Rule("persistence", "scheduled task", ("/create",)),
        _Rule(_EVASION, _SCAN, ("windows defender", r"/(?:disable|delete)\b")),
        _Rule(_EVASION, _NO_RESTORE, (r"\\systemrestore\\", r"/(?:disable|delete)\b"))),
    "disable-scheduledtask unregister-scheduledtask": (
        _Rule(_EVASION, _SCAN, ("windows defender",)), _Rule(_EVASION, _SCAN, after="windows defender"),
        _Rule(_EVASION, _NO_RESTORE, (r"\\systemrestore\b",))),
    # what it starts comes first: programs that colour code carry lists of such short names
    "saps": (_Rule("execute", "Start-Process", (
        r"\A (?:-\w+ (?:(?:hidden|minimized|maximized|normal|runas) )?){0,6}"
        r"(?:[^ ]{0,200}[$%\\]|[\w.-]{1,60}\.exe\b|(?:powershell|pwsh|cmd)\b)",)),),
    "conhost": (_Rule("execute", "hides the window of a command", (r"\A (?:--\w+ \d+ ){0,3}--headless ",)),),
    "cmstp": (_Rule("execute", "runs a profile for a connection", (r"/(?:s|ni|au)\b", r"\.inf\b")),),
    "pcalua": (_Rule("execute", _DETOUR, (r"-a\b",)),),
    "scriptrunner": (_Rule("execute", _DETOUR, (r"-appvscript\b",)),),
    # `ssh -o ProxyCommand="ssh -W %h:%p jump"` is the ordinary way through another computer
    "ssh": (_Rule("execute", _DETOUR, (rf"(?<!permit)localcommand[ =]|proxycommand[ =]{{1,3}}(?:[^ ]{{0,200}}\\)?{_TOOLS}\b",)),),
    "scp": (_Rule("download", "copies a file from a bare address",
                  (r"(?:\A| |@)(?!10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}:",)),),
    "odbcconf": (_Rule("execute", _DETOUR, ("regsvr",)),),
    "installutil": (_Rule("execute", _DETOUR, ("/logtoconsole=false", r"/u\b")),),
}

_UNKNOWN = "download from an unnamed server"
# Does curl write the answer into a file, and wget not?
_NOWHERE = r"(?! ?(?:-(?: |\Z)|/dev/null))"
_KEPT = (rf" (?:-\w{{0,6}}o|--output[ =]){_NOWHERE}| --remote-name\b|(?<![2&>])>{{1,2}}{_NOWHERE}(?! ?[&>])"
         rf"|\| ?{_SUDO}(?:tar|tee|cpio|funzip|bsdtar)\b")
_NOT_KEPT = r"--spider\b|--delete-after\b| (?:-\w{0,6}o|--output-document[ =]) ?(?:-(?: |\Z)|/dev/null)"
# The text is in lower case, so `-f name=` is a form and `-f` alone is --fail.
_SENDS = r" (?:-d|-t|--data[\w-]{0,20}|--form(?:-string)?|--upload-file)[ =]| -f ['\"]?[\w-]{1,40}="
_AS_CODE = rf"(?:\b(?:eval|source|{_INTERPRETER})|(?:\A| )\.) (?:-\w+ )?[$<] (?:[\w./-]{{1,60}} ?)?\Z"  # eval "$(curl
_PACKED, _UNPACK = "runs a packed text", r"-(?:i?di?|r\w?|-decode)\b"
_FOLLOWED = (
    _Rule("", _UNKNOWN, (UNNAMED,), saves="download"),
    _Rule("download execute", _ANSWER, (rf"{UNNAMED}.{{0,300}}{_PIPED}",), line=True),
    _Rule("download execute", _ANSWER, (UNNAMED,), after=_AS_CODE),
    _Rule("download execute", _ANSWER, (r"\| ?(?:/usr/bin/)?osascript\b(?! -e\b| [\w./$~])",), line=True))

# Shell scripts of macOS and Linux. `curl https://name/install.sh | sh` is how much ordinary
# software is installed, so there a download counts when it hides where it comes from.
_SHELL: Dict[str, Sequence[_Rule]] = {
    "curl": (
        _Rule("download", _UNKNOWN, (UNNAMED, _KEPT), line=True),
        _Rule("upload", "sends data to an unnamed server", (UNNAMED, _SENDS)), *_FOLLOWED),
    "wget": (_Rule("download", _UNKNOWN, (UNNAMED,), unless=_NOT_KEPT), *_FOLLOWED),
    "base64 xxd": (
        _Rule("", _UNPACKED, (_UNPACK,), saves="unpack"),
        _Rule("unpack execute", _PACKED, (rf"{_UNPACK}.{{0,200}}{_PIPED}",), line=True)),
    "spctl": (_Rule(_OFF, "Gatekeeper switched off", ("--(?:master|global)-disable",)),),
}


class Use(NamedTuple):
    """One thing that the commands of a script do."""
    category: str
    label: str
    words: Words = ()


class _Test(NamedTuple):
    uses: Tuple[Use, ...]
    saved: Optional[Use]                         # counts once the saved file is started
    told: re.Pattern[str]
    after: Optional[re.Pattern[str]]
    line: bool
    words: Words


def _needed(patterns: Sequence[re.Pattern[str]]) -> Words:
    return tuple(need for need in map(need_of, patterns) if need)


def _uses(does: str, label: str, words: Words) -> Tuple[Use, ...]:
    return tuple(Use(category, label, words) for category in does.split())


def _test(name: str, rule: _Rule) -> _Test:
    words = ((name,), *_needed([re.compile(part) for part in (*rule.told, rule.after)]))
    told = "".join(f"(?=.*(?:{part}))" for part in rule.told) + (f"(?!.*(?:{rule.unless}))" if rule.unless else "")
    return _Test(_uses(rule.does, rule.label, words),
                 Use(rule.saves, rule.label, words) if rule.saves else None, re.compile(r"\A" + told),
                 re.compile(rule.after) if rule.after else None, rule.line, words)


def _compiled(table: Dict[str, Sequence[_Rule]]) -> Dict[str, List[_Test]]:
    return {name: [_test(name, rule) for rule in rules] for names, rules in table.items() for name in names.split()}


_FOR_WINDOWS, _FOR_SHELL = _compiled(_WINDOWS), _compiled(_SHELL)
_PLACES = {name: re.compile(re.escape(name) + r"(?:\.exe|\.com)?(?![\w.:=-])") for name in (*_FOR_WINDOWS, *_FOR_SHELL)}


class _Row(NamedTuple):
    uses: Tuple[Use, ...]
    parts: List[re.Pattern[str]]
    within: int                                  # characters from each to the next; 0: anywhere
    words: Words


def _row(does: str, label: str, within: int, *parts: str) -> _Row:
    patterns = [re.compile(part) for part in parts]
    words = _needed(patterns)
    return _Row(_uses(does, label, words), patterns, within, words)


_CONTROLS = "gives a server a command line"
# What takes several words that need not stand in one command.
_ROWS = [
    # Ordinary BitLocker provisioning alone is not evidence of denying access.
    _row("destructive_encryption", "removes BitLocker protectors and starts encryption", 2048,
         r"\bmanage-bde(?:\.exe)?\b[^\n]{0,24}[-/]protectors +[-/]delete\b",
         r"\bmanage-bde(?:\.exe)?\b[^\n]{0,24}[-/]on\b"),
    _row("destructive_encryption", "removes BitLocker protectors and starts encryption", 2048,
         r"\bremove-bitlockerkeyprotector\b", r"\benable-bitlocker\b"),
    _row("destructive_encryption", "encrypts a volume after removing its protectors", 2048,
         r"\bwin32_encryptablevolume\b", r"\.deletekeyprotectors?\b", r"\.encrypt\b"),
    _row("recovery", _SHADOWS, 0, r"\bdiskshadow\b", r"\bdelete shadows all\b"),
    _row("recovery", _SHADOWS, 300, r"\bwin32_shadowcopy\b",
         r"\.\s{0,5}delete_?\b|\bremove-(?:wmiobject|ciminstance)\b|\br(?:wmi|cim)\b|name['\"\s]{1,5}delete\b"),
    # Deleting local snapshots alone is how people make room on a full disk.
    _row("recovery", "snapshots of Time Machine deleted", 0, r"\btmutil disable\b", r"\bdeletelocalsnapshots\b"),
    _row(_OFF, _STOPPED, 0, rf"\bget-service\b[^\n|;]{{0,120}}\b{_DEFENDER}[^\n|;]{{0,80}}\| ?"
                            r"(?:stop-service\b|set-service\b[^\n|;]{0,80}\b(?:disabled|stopped)\b)"),
    _row(_EVASION, "Defender exclusion added", 300, r"\bmsft_mppreference\b", r"\bexclusion(?:path|process|extension)\b"),
    _row("persistence", "starts on an event of Windows", 0,
         r"\b__eventfilter\b", r"\b(?:commandline|activescript)eventconsumer\b"),
    _row("shellcode", "makes memory to run machine code in", 0,
         r"\bvirtualalloc(?:ex)?\b", r"\b(?:dllimport|getdelegateforfunctionpointer)\b"),
    _row("remote_shell", _CONTROLS, 2000, r"\bnet\.sockets\.tcpclient\b", r"\bgetstream\b",
         r"\b(?:iex|invoke-expression|cmd\.exe)\b"),
    _row("remote_shell", _CONTROLS, 0, r"\b(?:ba|z|k|da)?sh -i\b[^\n]{0,60}/dev/(?:tcp|udp)/"),
    _row("remote_shell", _CONTROLS, 0, r"\bnc(?:at)?\b[^\n|;&]{0,80} -[ce] ?/(?:usr/)?bin/"),
    _row("remote_shell", _CONTROLS, 300, r"\bmkfifo\b", r"\bsh -i\b", r"\b(?:nc|ncat|telnet)\b|\bs_client\b"),
    _row("remote_shell", _CONTROLS, 500, r"\bsocket\.socket\b", r"\bdup2\b", r"\b(?:sh|bash|cmd\.exe)\b"),
    _row("remote_shell", _CONTROLS, 0, r"\b(?:fsockopen|use socket|tcpsocket\.(?:new|open))\b[^\n]{0,400}"
                                       r"\b(?:exec|shell_exec|proc_open|system)\b[^\n]{0,60}\bsh\b"
                                       r"|\bsocat\b[^\n]{0,200}\bexec:"),
    # eval "$(echo ... | base64 -d)"; the packed text may be long
    _row("unpack execute", _PACKED, 0,
         rf"\b(?:eval|source|{_INTERPRETER})\s{{1,9}}(?:-\w{{1,9}}\s{{1,9}})?[\"']?[$<]\(\s{{0,9}}(?:echo|printf|cat)\b"
         rf"[^;&|$()\n]*\|\s{{0,9}}base64\s{{1,9}}{_UNPACK}"),
    _row("credential_theft", "asks for the password and sends it or tries it", 0, r"\bhidden answer\b",
         rf"\bdscl\b[^\n]{{0,60}}[ -]authonly\b|\bcurl\b[^\n]{{0,200}}(?:{_SENDS})"),
    _row("credential_theft", _PASSWORDS, 0,
         r"\bcomsvcs(?:\.dll)?\b[^\n]{0,20}(?:minidump|#\+?0{0,9}24)\b"
         r"|\bprocdump(?:64)?(?:\.exe)?\b[^\n]{0,100}\blsass\b|\bsekurlsa::"
         r"|\bharddiskvolumeshadowcopy[^\n]{0,40}\\(?:ntds\.dit|config\\sam)\b"),
    _row("credential_theft", "copies the passwords of a browser", 0,
         r"(?:\b(?:default|user data|chrome|edge|brave-browser)|profile[ \d*]{0,4}|\*)[\\/]{1,2}login\\? data\b"
         r"|\bkey4\.db\b"),
    _row("download execute", _ANSWER, 300, r"\bpythonw?[\d.]{0,5}(?:\.exe)?['\"]?\s{1,9}-c\b", r"\bexec\b",
         r"\b(?:urlopen|requests?)\b", UNNAMED),
    _row("download execute", "runs a script from an address", 0,
         r"\b(?:getobject|bindtomoniker)\b[\s(\"']{1,8}script:https?://"),
]


# ------------------------------------------------------------- finding the commands
_CONTINUED = {False: re.compile(r"(?:[`^]|(?<=[|,])[ \t]*)\r?\n[ \t]*"), True: re.compile(r"\\\r?\n[ \t]*")}
_BRACED = re.compile(r"\$\{(\w{1,60}(?::\w{1,60})?)(?::?-\d{1,5})?\}")       # ${name}, ${port:-8080}
_IN_NAME = tuple("_-$%!")
_METHODS = frozenset("downloadfile downloadfileasync savetofile writeallbytes "
                     "regwrite setvalue setdwordvalue setstringvalue".split())

_STARTED = Use("execute", "starts the file it fetched or unpacked")
_FROM_FOLDER = Use("download", "names a program in a web folder")


def _places(low: str, name: str) -> Iterator[Tuple[int, int]]:
    """Every place where the program is named, and not a longer word or a variable."""
    for match in _PLACES[name].finditer(low):
        before = low[match.start() - 1:match.start()]
        if not (before.isalnum() or before in _IN_NAME or before == "." and name not in _METHODS):
            yield match.span()


def _line_before(low: str, at: int) -> str:
    first = max(at - MAX_BEFORE, 0)
    return low[max(low.rfind("\n", first, at) + 1, first):at]


def _passed(tests: Sequence[_Test], low: str, at: int, line: str) -> Iterator[_Test]:
    """The tests that a command passes; `line`: what follows its program."""
    said, whole = loose(line[:end_of(line)]), loose(line)
    for test in tests:
        if test.told.match(whole if test.line else said) and (
                test.after is None or test.after.search(loose(_line_before(low, at)))):
            yield test


def registry_uses(changes: Sequence[str]) -> Tuple[List[Tuple[int, Use]], bool]:
    """What changes of the registry do, each with its number, and did a limit stop the search?
    A change is told like the rest of a `reg` command in lower case: " add KEY /v NAME /t TYPE /d DATA /f"."""
    uses: List[Tuple[int, Use]] = []
    left = MAX_USES
    for first in range(0, len(changes), 500):
        block = changes[first:first + 500]
        possible = _possible("reg" + "\n".join(block))
        for number, change in enumerate(block, first) if possible else ():
            said = loose(change[:MAX_TOLD])
            for test in _possible("reg" + change, possible):
                left -= 1
                if left < 0:
                    return uses, True
                if test.told.match(said):
                    uses.extend((number, use) for use in test.uses)
    return uses, False


def _possible(low: str, tests: Optional[Sequence[_Test]] = None) -> List[_Test]:
    """The tests for `reg` whose words all stand in the text."""
    return [test for test in (_FOR_WINDOWS["reg"] if tests is None else tests)
            if not any(put_together(words, low) for words in test.words)]


def _in_row(low: str, row: _Row) -> bool:
    """Do all its parts stand in the text, each near enough to the one before?"""
    if any(put_together(words, low) for words in row.words):
        return False
    if not row.within:
        return all(part.search(low) for part in row.parts)
    ends = [match.end() for match in row.parts[0].finditer(low)]
    for part in row.parts[1:]:
        found = []
        for match in part.finditer(low) if ends else ():
            place = bisect_right(ends, match.start())
            if place and match.start() - ends[place - 1] <= row.within:
                found.append(match.end())
        ends = found
    return bool(ends)


# `irm example.test/a`, `curl -s 203.0.113.9/a`: the program puts http:// in front itself. Only
# switches that take no value may stand between: in `curl -o install.sh` it is the name of a file.
_WITHOUT_HTTP = re.compile(
    r"\b(?:curl|wget|iwr|irm|invoke-(?:webrequest|restmethod))(?:\.exe)?"
    r"(?:[ \t]{1,9}(?:-[fslkgqnvi]{1,9}|-q?o[ \t]?-|-useb(?:asicparsing)?|-uri"
    r"|--(?:fail|silent|show-error|location|insecure|quiet|no-check-certificate))){0,8}[ \t]{1,9}[\"']?"
    r"(?=(?:[\w-]{1,63}\.){1,9}(?:[a-z]{2,24}|\d{1,3})(?::\d{1,5})?(?:[/?\s\"'`|)]|\Z))")


def commands_in(low: str, shell: bool = False) -> Tuple[List[Use], bool]:
    """What the commands in the lower-case text do, and did a limit stop the search?
    `shell`: a script for the shell of macOS or Linux."""
    low = _WITHOUT_HTTP.sub(r"\g<0>http://", _BRACED.sub(r"$\1", _CONTINUED[shell].sub(" ", low)))
    if shell:
        low = low.replace("`", "$(")             # the older way to write it
    uses: Dict[Use, None] = {}                   # each once, in the order found
    files: SavedFiles[Use] = SavedFiles(low, shell)
    left, cut = MAX_USES, False
    for name, tests in (_FOR_SHELL if shell else _FOR_WINDOWS).items():
        possible = [test for test in tests if not any(put_together(words, low) for words in test.words)]
        for at, end in _places(low, name) if possible else ():
            left -= 1
            if left < 0:
                cut = True
                break
            line = low[end:end + MAX_TOLD].split("\n", 1)[0]
            for test in _passed(possible, low, at, line):
                uses.update(dict.fromkeys(test.uses))
                if test.saved:
                    files.add(name, line, test.saved.category == "download", test.saved)
    if not shell:
        for program in WEB_FOLDER.finditer(low):
            uses[_FROM_FOLDER] = None
            files.follow(program.group(), _FROM_FOLDER)
    for saved in files.started():
        uses.update({saved: None, _STARTED: None})
    for row in _ROWS:
        if _in_row(low, row):
            uses.update(dict.fromkeys(row.uses))
    return list(uses), cut or files.cut


# A command window in minified JavaScript can span several properties.
# Only dispute URLs that are independent literal values in a named,
# all-string record. Do not match on property names or particular URLs.
_JS_RECORD = re.compile(r"(?:\A|[\s,;])([\w$]{1,64})[ \t]{0,20}=[ \t]{0,20}(\{[^{}\r\n]{1,2048}\})")
_JS_FIELD = re.compile(
    r"""[,{][ \t]{0,20}(?:[\w$]{1,64}|"[\w$-]{1,64}"|'[\w$-]{1,64}')[ \t]{0,20}:[ \t]{0,20}"""
    r"""("[^"\\\r\n]{0,512}"|'[^'\\\r\n]{0,512}')[ \t]{0,20}(?=[,}])""")
_JS_LAUNCH = re.compile(
    r"\b(?:child_process|wscript|cscript|shellexecute|createprocess|cmd\.exe|shell\.application)\b"
    r"|\b(?:spawn(?:sync)?|execfile(?:sync)?|shell\.run|eval|launch)\s*\(")
# JavaScript's Function constructor can evaluate text. The lowercase
# function keyword introduces a declaration or expression.
_JS_CALL = re.compile(r"""(?:(?:\b(?i:exec|run|execute)|\bFunction)|\[\s*['"](?i:exec|run|execute)['"]\s*\])\s*\(""")
_JS_READ = re.compile(
    r"""(?<![\w$])([\w$]{1,64})\s*(?:\??\.\s*([\w$]{1,64})|\[\s*['"]([\w$-]{1,64})['"]\s*\])""")
_JS_ALIAS = re.compile(r"(?<![\w$])([\w$]{1,64})\s*=\s*([\w$]{1,64})\s*(?=[,;)}]|\Z)")
_JS_OPTIONS = re.compile(r"\b(?:curl|wget)(?:\.(?:exe|com))?\s+[-/$%]")
_JS_WORD = re.compile(r"[\w$]+")
_MAX_JS_ARGUMENTS = 4096  # complete call, including nested expressions and string literals
_MAX_JS_LINKS = 128


def _js_addresses(record: str) -> List[Tuple[int, int, str]]:
    if _JS_OPTIONS.search(record):
        return []
    addresses: List[Tuple[int, int, str]] = []
    pos = 0
    while pos < len(record) - 1:
        field = _JS_FIELD.match(record, pos)
        if not field:
            return []
        value = field[1][1:-1]
        if value.startswith(("https://", "http://")) and not any(c.isspace() for c in value):
            start = field.start(1) + 1
            addresses.append((start, start + value.index(":"), value))
        pos = field.end()
    return addresses


def _js_supplied(source: str, records: Set[str], fields: Set[Tuple[str, str]]) -> bool:
    """Keep the claim if a runner uses these fields or arguments are ambiguous."""
    low = source.lower()
    if any((read[1], read[2] or read[3]) in fields for read in _JS_READ.finditer(low)):
        return True
    if any(alias[2] in records for alias in _JS_ALIAS.finditer(low)):
        return True
    remaining = 2 * len(source)  # nested calls must not cost quadratic time
    for call in _JS_CALL.finditer(source):
        start = call.end()
        depth = 1
        quote = ""
        for n in range(start, min(start + min(_MAX_JS_ARGUMENTS, remaining), len(source))):
            char = source[n]
            if quote:
                if char == quote and source[n - 1] != "\\":
                    quote = ""
            elif char in "'\"`":
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if not depth:
                    remaining -= n + 1 - start
                    if not records.isdisjoint(word.lower() for word in _JS_WORD.findall(source, start, n)):
                        return True
                    break
        else:
            return True
    return False


def _js_links(low: str) -> Iterator[Tuple[str, str, int, int, str]]:
    for obj in _JS_RECORD.finditer(low):
        window = low[max(obj.start() - MAX_TOLD, 0):obj.end()]
        if "curl" not in window and "wget" not in window:
            continue
        for a, b, value in _js_addresses(obj[2]):
            yield obj[1], value, obj.start(2) + a, obj.start(2) + b, obj[2]


def js_link_fields_only(sources: Sequence[str], low: str, uses: Sequence[Use]) -> bool:
    """Recheck a lone download claim without joining independent label and link values."""
    if not uses or any(u.label != _FETCH_TOOL for u in uses) or _JS_LAUNCH.search(low):
        return False
    original: Set[Tuple[str, str]] = set()
    fields: Set[Tuple[str, str]] = set()
    for index, (name, value, _, _, record) in enumerate(_js_links(sources[0].lower())):
        if index >= _MAX_JS_LINKS:
            return False
        for field in _JS_FIELD.finditer(record):
            fields.add((name, field[0][1:].split(":", 1)[0].strip(" \t'\"")))
        original.add((name, value))
    records: Set[str] = set()
    disputed: List[Tuple[int, int]] = []
    for name, value, a, b, _ in _js_links(low):
        if (name, value) not in original or len(disputed) >= _MAX_JS_LINKS:
            return False
        records.add(name)
        disputed.append((a, b))
    if not disputed:
        return False
    # Check uses throughout the script, including calls before the definition.
    if any(_js_supplied(source, records, fields) for source in sources):
        return False
    # Keep positions, separators and other commands intact. Re-apply the
    # regular command rules, including output switches and cut-off checks.
    parts: List[str] = []
    pos = 0
    for a, b in disputed:
        parts.extend((low[pos:a], "_" * (b - a)))
        pos = b
    parts.append(low[pos:])
    other, limited = commands_in("".join(parts))
    return not other and not limited
