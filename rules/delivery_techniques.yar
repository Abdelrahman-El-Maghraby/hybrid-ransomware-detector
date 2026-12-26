/*
    delivery_techniques.yar
    Original rules (4.4.0-beta.2) for the file types that replaced Office macros
    as first stages after macros from the internet were blocked by default:
    Windows shortcuts with a hidden command line, HTML Applications, encoded
    scripts, OneNote notebooks carrying a script or program, and the
    LOLBin download one-liners they all run. Written from scratch for this
    project; each rule was run over a benign corpus before it was added.
*/


rule LNK_Shortcut_Runs_Script_Host
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Windows shortcut whose arguments use a script host or LOLBin as attacks do"
        severity    = "high"
        mitre       = "T1204.002"
    strings:
        $mshta      = "mshta"       nocase wide ascii
        $powershell = "powershell"  nocase wide ascii
        $certutil   = "certutil"    nocase wide ascii
        $regsvr32   = "regsvr32"    nocase wide ascii
        $rundll32   = "rundll32"    nocase wide ascii
        $http       = "http://"     nocase wide ascii
        $https      = "https://"    nocase wide ascii
        $js         = "javascript:" nocase wide ascii
        $vbs        = "vbscript:"   nocase wide ascii
        $encoded    = " -enc"       nocase wide ascii
        $iex        = "iex"         nocase wide ascii fullword
        $hidden     = "hidden"      nocase wide ascii
        $variable   = "$env:"       nocase wide ascii
        $decode     = "-decode"     nocase wide ascii
        $scriptlet  = "scrobj"      nocase wide ascii
        $temp       = "%temp%"      nocase wide ascii
        $public     = "\\Users\\Public" nocase wide ascii
    condition:
        uint32(0) == 0x0000004C and uint32(4) == 0x00021401   // shell link header + CLSID
        // CR-54: one of these programs, a hidden window or "/c" alone is what administrators'
        // own shortcuts have, too; detectors/shortcuts.py reads and judges the whole command
        and (($mshta and any of ($http, $https, $js, $vbs))
             or ($powershell and ($encoded or ($iex and any of ($http, $hidden, $variable))))
             or ($certutil and any of ($http, $https, $decode))
             or ($regsvr32 and $scriptlet)
             or ($rundll32 and any of ($js, $temp, $public)))
}

rule HTA_Application_With_Script_Execution
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "HTML Application that creates shell / process objects"
        severity    = "high"
        mitre       = "T1218.005"
    strings:
        $hta  = "<hta:application" nocase ascii wide
        $x1   = "WScript.Shell"     nocase ascii wide
        $x2   = "Shell.Application" nocase ascii wide
        $x3   = "Win32_Process"     nocase ascii wide
        $x4   = "Scripting.FileSystemObject" nocase ascii wide
        $x5   = "ADODB.Stream"      nocase ascii wide
        $run1 = ".Run"              nocase ascii wide
        $run2 = ".Exec"             nocase ascii wide
        $run3 = "ShellExecute"      nocase ascii wide
        $run4 = ".SaveToFile"       nocase ascii wide
    condition:
        $hta and any of ($x*) and any of ($run*)
}

rule Script_Encoder_Encoded_Block
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Windows Script Encoder output (.vbe / .jse) - source deliberately hidden"
        severity    = "medium"
        mitre       = "T1027"
    strings:
        $se = /#@~\^[A-Za-z0-9+\/]{6}==/
    condition:
        $se
}

rule OneNote_Embedded_Script_Or_Program
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "OneNote notebook with an embedded file that runs on double-click"
        severity    = "high"
        mitre       = "T1566.001"
    strings:
        // FileDataStoreObject header GUID {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}
        $fdso = { E7 16 E3 BD 65 26 11 45 A4 C4 8D 4D 0B 7A 9E AC }
        $e1 = ".hta"  nocase wide ascii
        $e2 = ".vbs"  nocase wide ascii
        $e3 = ".js\x00" nocase wide ascii
        $e4 = ".cmd"  nocase wide ascii
        $e5 = ".bat"  nocase wide ascii
        $e6 = ".exe"  nocase wide ascii
        $e7 = ".lnk"  nocase wide ascii
        $e8 = ".ps1"  nocase wide ascii
        $e9 = ".wsf"  nocase wide ascii
        $mz = { 4D 5A 90 00 }
    condition:
        // .one section header GUID {7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}
        uint32(0) == 0x7B5C52E4 and uint32(4) == 0x4DA7D88C
        and $fdso and (any of ($e*) or $mz)
}

rule LOLBin_Download_Command
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Built-in Windows tool used to download a file (certutil / bitsadmin / mshta)"
        severity    = "high"
        mitre       = "T1105"
    strings:
        $c1 = /certutil(\.exe)?\s+[^\r\n]{0,40}-urlcache[^\r\n]{0,40}https?:\/\//  nocase ascii wide
        $c2 = /bitsadmin(\.exe)?\s+\/transfer\s+[^\r\n]{0,80}https?:\/\//        nocase ascii wide
        $c3 = /mshta(\.exe)?\s+["']?(https?:\/\/|javascript:|vbscript:)/          nocase ascii wide
        $c4 = /regsvr32(\.exe)?\s+[^\r\n]{0,40}\/i:\s*https?:\/\/[^\r\n]{0,120}scrobj/ nocase ascii wide
    condition:
        any of them
}

rule PowerShell_Defender_Tampering
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Turns off Microsoft Defender or excludes paths from scanning"
        severity    = "high"
        mitre       = "T1562.001"
    strings:
        $mp1 = "Set-MpPreference" nocase ascii wide
        $mp2 = "Add-MpPreference" nocase ascii wide
        $d1  = "DisableRealtimeMonitoring" nocase ascii wide
        $d2  = "DisableBehaviorMonitoring" nocase ascii wide
        $d3  = "DisableIOAVProtection"     nocase ascii wide
        $d4  = "DisableScriptScanning"     nocase ascii wide
        // CR-48: "-DisableRealtimeMonitoring $false" switches the protection on
        $on  = /Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)[ \t:=]{1,4}(\$false|0)\b/ nocase ascii wide
        $x1  = "ExclusionPath"             nocase ascii wide
        $x2  = "ExclusionProcess"          nocase ascii wide
        $x3  = "ExclusionExtension"        nocase ascii wide
        $reg = "\\Windows Defender\\DisableAntiSpyware" nocase ascii wide
        // S-Y2: an excluded folder counts when it is broad or user-writable (where
        // droppers write) or next to a download; a build agent excluding its own
        // work folder does not. The script layer still notes any exclusion.
        $root = /ExclusionPath\s+["']?[A-Za-z]:\\?["']?\s*($|[\r\n;|])/ nocase ascii wide
        $b1  = "\\Users"              nocase ascii wide
        $b2  = "\\Temp"               nocase ascii wide
        $b3  = "\\AppData"            nocase ascii wide
        $b4  = "\\ProgramData"        nocase ascii wide
        $b5  = "\\Start Menu\\Programs\\Startup" nocase ascii wide
        $b6  = /\$env:(TEMP|TMP|APPDATA|LOCALAPPDATA|PUBLIC|ProgramData|USERPROFILE)/ nocase ascii wide
        $b7  = /%(TEMP|TMP|APPDATA|LOCALAPPDATA|PUBLIC|ProgramData|USERPROFILE)%/ nocase ascii wide
        $dl1 = "Invoke-WebRequest"     nocase ascii wide
        $dl2 = "DownloadFile"          nocase ascii wide
        $dl3 = "DownloadString"        nocase ascii wide
        $dl4 = "Start-BitsTransfer"    nocase ascii wide
    condition:
        ($mp1 and #d1 + #d2 + #d3 + #d4 > #on) or ($mp2 and ($x2 or $x3)) or $reg
        or ($mp2 and $x1 and ($root or any of ($b*) or any of ($dl*)))
}


/*
    B1 (part 5.10, Claude Duet test run, 2026-12-11): delivery techniques that
    current phishing uses instead of macros and plain attachments: ClickFix
    paste-and-run pages, Internet shortcuts to remote programs, search-ms links
    to remote WebDAV folders, and Management Console (.msc) files that run
    script. Each rule fires on the inert examples in tests/b1_examples.py and on
    none of the benign ones there or in a sweep of 174,638 benign files. Not yet
    measured on real lures (RELEASE_READINESS M1, in the isolated VM): a
    starting point, to be tuned on real samples.
*/
rule ClickFix_Paste_And_Run_Lure
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Page that copies a download-and-run command to the clipboard and tells the reader to paste it into a run dialog, terminal or file manager"
        severity    = "high"
        mitre       = "T1204.004"
    strings:
        $cb1 = "clipboard.writeText"    nocase ascii wide
        $cb2 = /execCommand\s*\(\s*["']copy["']/ nocase ascii wide
        $cb3 = "clipboardData.setData"  nocase ascii wide
        // what the pasted command does: fetch and run something
        $d1  = /\b(iex|iwr|irm|Invoke-Expression|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|Start-BitsTransfer)\b/ nocase ascii wide
        $d2  = /mshta(\.exe)?\s+["']?https?:\/\// nocase ascii wide
        $d3  = /powershell(\.exe)?[^\r\n"'`]{0,60}\s-(e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{20,}/ nocase ascii wide
        $d4  = /msiexec(\.exe)?\s+[^\r\n]{0,20}https?:\/\// nocase ascii wide
        $shell = /\b(curl|wget)\b[^\r\n|]{0,60}https?:\/\/[^\r\n|]{1,128}\|\s{0,12}(ba|z)?sh\b/ nocase ascii wide
        $terminal = /\b(open|launch)\s{1,8}(the\s{1,8})?terminal\b/ nocase ascii wide
        $paste = /\b(cmd|command)\s{0,8}\+\s{0,8}v\b/ nocase ascii wide
        $explorer = /\b(file explorer|file dialog|address bar)\b/ nocase ascii wide
        $focus = /\b(ctrl|control)\s{0,8}\+\s{0,8}l\b/ nocase ascii wide
        // where the reader is told to paste it
        $r1  = /\bWin(dows)?\b[^\r\n+<]{0,24}\+\s*["']?R\b/ nocase ascii wide
        $r2  = /\bWin(dows)?\b[^\r\n+<]{0,24}\+\s*["']?X\b/ nocase ascii wide
        $r3  = "Run dialog"             nocase ascii wide
    condition:
        filesize < 5MB and any of ($cb*) and (
            (any of ($d*) and (any of ($r*) or ($explorer and $focus)))
            or ($shell and $terminal and $paste))
}

rule Internet_Shortcut_Remote_Payload
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Internet shortcut (.url) that opens a file on a remote share or a program over the web, or loads its icon from a remote share"
        severity    = "high"
        mitre       = "T1204.002"
    strings:
        $hdr = "[InternetShortcut]" nocase ascii wide
        $u1  = /\bURL\s*=\s*file:(\/\/|\\\\)[^\/\\\r\n]/ nocase ascii wide
        $u2  = /\bURL\s*=\s*\\\\[^\\\r\n]/ nocase ascii wide
        $u3  = /\bURL\s*=\s*https?:\/\/[^\r\n?#]{1,300}\.(exe|scr|com|pif|hta|vbs|vbe|js|jse|wsf|bat|cmd|ps1|msi|cpl|dll|lnk)(["'?#]|\s|$)/ nocase ascii wide
        $i1  = /\bIconFile\s*=\s*(\\\\|file:(\/\/|\\\\)[^\/\\\r\n])/ nocase ascii wide
    condition:
        filesize < 64KB and $hdr in (0..1024) and any of ($u*, $i1)
}

rule Search_MS_Remote_WebDAV_Location
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "search-ms: link that opens Windows Search on a remote WebDAV folder (files shown as if local)"
        severity    = "high"
        mitre       = "T1204.002"
    strings:
        $s1 = "search-ms:"            nocase ascii wide
        $s2 = "search:query="         nocase ascii wide
        $l1 = /crumb=location:\s*(\\\\|%5C%5C)[^&"'\s<]{0,200}(@SSL|@[0-9]{2,5}|DavWWWRoot)/ nocase ascii wide
        $l2 = /crumb=location:\s*(https?:|%68%74%74%70)/ nocase ascii wide
    condition:
        filesize < 5MB and any of ($s*) and any of ($l*)
}

rule MSC_Console_Runs_Script_Or_Command
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Management Console file (.msc) that runs script through apds.dll or a javascript: link, or a command-line task that starts a script host to fetch or decode"
        severity    = "high"
        mitre       = "T1218.014"
    strings:
        $mmc  = "<MMC_ConsoleFile"     nocase ascii wide
        $apds = "apds.dll"             nocase ascii wide
        $js   = "javascript:"          nocase ascii wide
        // a command-line task counts when it starts a script host that fetches
        // or decodes something; "cmd /c gpupdate" or "powershell -File" does not
        $task = /<Task\s[^>]{0,200}Type\s*=\s*["']CommandLine["']/ nocase ascii wide
        $h1   = "powershell"           nocase ascii wide
        $h2   = "mshta"                nocase ascii wide
        $h3   = "wscript"              nocase ascii wide
        $h4   = "cscript"              nocase ascii wide
        $h5   = "rundll32"             nocase ascii wide
        $h6   = "certutil"             nocase ascii wide
        $h7   = "curl"                 nocase ascii wide
        $x1   = "http://"              nocase ascii wide
        $x2   = "https://"             nocase ascii wide
        $x3   = " -enc"                nocase ascii wide
        $x4   = "DownloadString"       nocase ascii wide
        $x5   = /\b(iex|iwr|irm)\b/   nocase ascii wide
    condition:
        filesize < 10MB and $mmc in (0..1024)
        and ($apds or $js or ($task and any of ($h*) and any of ($x*)))
}
