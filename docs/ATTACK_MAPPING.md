# MITRE ATT&CK mapping

Which ATT&CK (Enterprise) technique each Aegis Sentinel detection covers, and
what it does not cover. Technique IDs follow ATT&CK v17 (2025). Where a check
covers a technique only in part, the "Notes" column says how far.

How to read the PR column: a number is the pull request that added or extended the
check. All of them are in main since #138 (2026-12-15); **main** alone means the check
is older than those pull requests.

`tests/test_attack_mapping.py` fails when a scoring indicator or a YARA rule in
the repository is missing from this page, so the page cannot fall behind.

## 1. File scanning: scoring indicators

Indicators from `detectors/indicators.yaml`. A file's verdict comes from the
sum of these; the mapping says what an indicator is evidence of, not that one
indicator alone proves the technique.

### Ransomware impact

| Indicator | Technique | Notes | PR |
|---|---|---|---|
| `encrypted_content` | T1486 Data Encrypted for Impact | Signature gone and random bytes; with #114 also files encrypted in parts with the header kept | main, #114 |
| `format_mismatch` | T1036.008 Masquerade File Type | Content does not match the extension; also how renamed encrypted files show | main |
| `sandbox_ransomware_behaviour` | T1486 | Mass rewrites seen in the optional sandbox | main |
| `pe_ransomware_imports` | T1486 | Crypto plus enumerate-and-rewrite imports in a Windows program | main |
| `pe_recovery_inhibition` | T1490 Inhibit System Recovery | Shadow-copy or backup deletion command lines inside a program | main |
| `elf_behaviour` | T1486, T1490, T1059.004 Unix Shell | Linux program strings: encrypt-and-rename loops, VM and backup removal | main |

### Execution and delivery

| Indicator | Technique | Notes | PR |
|---|---|---|---|
| `macro_autoexec` | T1204.002 Malicious File, T1059.005 Visual Basic | Auto-run trigger (AutoOpen, Document_Open) | main |
| `macro_exec_primitive` | T1059.005, T1105 Ingress Tool Transfer, T1047 Windows Management Instrumentation, T1559.002 Dynamic Data Exchange, T1547.001 Registry Run Keys / Startup Folder, T1562.001, T1486 | Shell, a download, an object that is not one of every day, a program written to the disk, a process started through WMI, a DDE command, a start with Windows, macro protection switched off, the files of a folder encrypted | main |
| `macro_suspicious` | T1059.005, T1485 Data Destruction, T1048 Exfiltration Over Alternative Protocol, T1070.004 File Deletion | Other suspicious calls; the words that every macro has are left out. A macro that starts by itself and, without asking, deletes a document or itself, copies documents to another computer or mails a file | main |
| `macro_dropper_synergy` | T1204.002, T1059.005, T1105 | Auto-run plus an exec or download call | main |
| `vba_stomping` | T1564.007 VBA Stomping | The P-code has texts or calls that the source does not show | main |
| `xlm_macros` | T1059 Command and Scripting Interpreter | Excel 4.0 macro sheets (no sub-technique exists) | main |
| `xll_addin` | T1137.006 Office Application Startup: Add-ins | Excel add-in code | main |
| `onenote_embedded_file` | T1204.002, T1566.001 Spearphishing Attachment | Runnable file inside a OneNote page | main |
| `document_download_link` | T1204.001 Malicious Link, T1566.002 Spearphishing Link | A document action, field, formula or external hyperlink names a program or archive at an IP address, in any spelling that a browser accepts | main |
| `document_program`, `document_script` | T1204.002, T1566.001, T1027.009 Embedded Payloads | A program or a script packed in an Office, RTF or PDF document | main |
| `document_exploit_object` | T1203 Exploitation for Client Execution | An Equation Editor object that holds code, a link that starts a script, JavaScript that fills the memory | main |
| `document_remote_object` | T1187 Forced Authentication, T1105, T1203 | An object, or a PDF action, that loads something from a server without a click | main |
| `document_command` | T1204.002, T1059, T1559.002 Dynamic Data Exchange | A PDF Launch action, a DDE field or link, or a slide that starts a program or a command | main |
| `document_opens_file` | T1059.007 JavaScript, T1204.002 | A script in a PDF that saves its attachment and opens it | main |
| `chm_shortcut_command` | T1218.001 Compiled HTML File | Help file runs a command | main |
| `msi_script_custom_action` | T1218.007 Msiexec | Installer script custom action | main |
| `script_behaviour` | T1059.001 PowerShell, .003, .004 Unix Shell, .005, .007 JavaScript, T1105, T1140, T1218 System Binary Proxy Execution, T1027.009 Embedded Payloads | Scripts that download, unpack or run code, or carry a program or shellcode | main |
| `script_behaviour` | T1204.002, T1187, T1547.001, T1021.001, T1559.002 | Windows and spreadsheet actions including remote folders, Run keys, RemoteApp redirection and DDE | main |
| `script_behaviour` | T1547.001 Registry Run Keys | One local RunOnce request remains evidence at a lower weight when the command and the archive supply no stronger signal (CR-72) | main |
| `script_behaviour` | T1486 Data Encrypted for Impact | Encrypts after deleting protectors, or password-protects an archive while removing originals | main |
| `script_behaviour` | T1490 Inhibit System Recovery | Restore points, backups or snapshots deleted, start-up repair off | main |
| `script_behaviour` | T1562.001 Disable or Modify Tools, .002, .004, T1548.002 Bypass User Account Control, T1553.001 Gatekeeper Bypass, T1036.003, T1112 | Protection, firewall, logs or the question for permission switched off; a Windows tool copied under another name | main |
| `script_behaviour` | T1053.005 Scheduled Task, T1547.001, .004, .014, T1037.001, T1546.003, .008, .010, .012, T1197 BITS Jobs | Starts again after a restart, at logon, or on an event | main |
| `script_behaviour` | T1003.001, .002, .003, T1555.003, T1056.002 GUI Input Capture, T1048 | Copies the passwords that Windows or a browser keeps, asks for one and sends it, sends data to a bare address | main |
| `shortcut_trick` | T1204.002, T1036 Masquerading, T1036.007 Double File Extension, T1027.009 Embedded Payloads, T1027.012 LNK Icon Smuggling, T1187 Forced Authentication | A Windows shortcut that hides its command, names two targets, carries data, or reaches for a stranger's server for its target, icon or working folder; what the command does is `script_behaviour` | main |
| `script_encoded` | T1027.010 Command Obfuscation | Encoded scripts (JSE/VBE, base64 blobs) | main |
| `script_obfuscation`, `js_obfuscation` | T1027.010 | Two signs of obfuscation, or a command that shows only once its pieces are put together | main |
| `emulated_dropper` | T1105, T1204.002 | Emulation saw download-and-run | main |
| `emulated_network` | T1105 | Emulation saw a URL being contacted | main |
| `sandbox_behaviour` | Depends on what ran | Generic sandbox signal | main |
| `external_relationship` | T1221 Template Injection, T1187 Forced Authentication, T1203 Exploitation for Client Execution | Kinds: remote template and frames/subdocuments (T1221; a template on the same disk or in the own network does not count), UNC paths that leak NTLM (T1187), exploit schemes and Follina-style OLE (T1203) | main |
| `disguised_executable` | T1036.008 | A program behind a document extension | main |
| `image_appended_payload` | T1027.009 Embedded Payloads | Payload after the end of an image | main |
| `hidden_content` | None in ATT&CK | Hidden text runs and invisible PDF text; supports the prompt-injection checks | main |

### Obfuscation and packing

| Indicator | Technique | Notes | PR |
|---|---|---|---|
| `pe_packed`, `elf_packed` | T1027.002 Software Packing | | main |
| `pe_unpacking_corroborated` | T1027.002, T1140 Deobfuscate/Decode | Unpacking signs with other evidence | #106 |
| `pe_writable_code` | T1027.002 | Writable and executable section, typical of self-unpacking | main |
| `pe_runtime_imports` | T1027.007 Dynamic API Resolution | Hidden imports resolved at run time | main |
| `pe_injection_imports` | T1055 Process Injection | The classic injection import chain | main |
| `pe_injection_corroborated` | T1055 | Injection in hidden or unpacked code | main |
| `pe_overlay_executable` | T1027.009 | Program appended to a program | main |
| `pe_overlay_encrypted` | T1027.013 Encrypted/Encoded File | Encrypted data appended to a program | main |
| `pe_malformed`, `elf_no_section_table` | T1027 Obfuscated Files or Information | Broken or stripped headers (weak alone) | main |
| `archive_encrypted`, `office_encrypted_unopened` | T1027.013 | A locked archive or document the scanner cannot open | main |
| `html_smuggling`, `web_download_construct`, `web_embedded_payload` | T1027.006 HTML Smuggling | | main |
| `svg_active_content` | T1027.006 | Script inside an SVG image | main |

### Phishing and masquerading

| Indicator | Technique | Notes | PR |
|---|---|---|---|
| `mail_risky_attachment` | T1566.001 Spearphishing Attachment | | main |
| `mail_deceptive_link` | T1566.002 Spearphishing Link | | main |
| `mail_dmarc_fail`, `mail_auth_fail` | T1566 Phishing | Sender fails DMARC, SPF or DKIM | main |
| `mail_display_name_spoof`, `mail_reply_to_mismatch` | T1656 Impersonation | | main |
| `mail_lure_subject` | T1566 | Pressure wording in the subject (semantic, capped low) | main |
| `mail_archive_password_in_body` | T1566.001, T1027.013 | The archive password is in the mail, to get past scanners | main |
| `mail_double_extension`, `archive_double_extension`, `file_double_extension` | T1036.007 Double File Extension | | main |
| `mail_rtlo_spoof`, `archive_rtlo_spoof`, `file_rtlo_spoof` | T1036.002 Right-to-Left Override | | main |
| `archive_java_launcher` | T1204.002 | Fully inspected Java launcher limited to return or a fixed console line | main |
| `archive_java_library` | T1204.002 | Scripts inside a Java library that starts nothing when it is opened, read to its end, without a way to run them | main |
| `java_connected_actions` | T1105, T1620, T1486, T1059, T1547 | Java code in a package without a declared start (a plug-in, a mod): one value goes from a download to a start, from decoded data to a class loader, from found files through a cipher and back, into a hidden shell or into a startup place | main |
| `java_unread_code` | T1027, T1027.001 | Java code in such a package that starts a program or loads code, in a method or a class that is built so that it cannot be read within fixed limits | main |
| `archive_executable` | T1204.002 | Program inside an archive, without the files that ordinary software brings with it | main |
| `archive_hidden_program` | T1564.001 Hidden Files and Directories, T1204.002 | The archive or disk image shows a shortcut and marks the program beside it as hidden | main |
| `qr_code_suspicious_url`, `qr_code_url` | T1566.002 | QR-code phishing | main |
| `web_credential_capture` | T1056.003 Web Portal Capture | A password form in a local HTML file | main |
| `ransom_note_text` | T1486 Data Encrypted for Impact | A claim and demand in a text file, page, document or mail, without proof that encryption took place | main |
| `web_delivery_context` | T1027.006, T1566.002, T1056.003 | Risky automatic download name, decoded redirect or POST of a password form | main |
| `web_redirect` | T1566.002 | Page that sends the reader elsewhere | main |

### No ATT&CK technique

| Indicator | Why | PR |
|---|---|---|
| `prompt_injection`, `prompt_injection_phrasing` | Attacks an AI reader, not the host. MITRE ATLAS AML.T0051 LLM Prompt Injection | main |
| `archive_zip_slip` | Path traversal against the extractor (CWE-22), also through a link (CWE-59) | main |
| `archive_zip_bomb` | Resource exhaustion against the scanner (CWE-409); for a program filled up with zeros T1027.001 Binary Padding | main |
| `archive_partially_scanned` | Coverage signal, not an attack | main |
| `scan_failed` | The file broke the scanner; a signal, not a technique | main |
| `local_db_hit`, `yara_match`, `fuzzy_family_match`, `virustotal`, `ml_classifier`, `llm_semantic`, `allowlisted` | Reputation and model signals: the technique is whatever the matched rule or family does (YARA rules are mapped in section 2) | main |
| `detector_plugin` | Points from an installed detector plugin: the technique is whatever that plugin looks for | #136 |

## 2. YARA rules

Bundled rules in `rules/`. Memory rules in `rules/memory/` run only against
process memory, never against files.

| Rule | Technique | PR |
|---|---|---|
| `Office_Macro_AutoExec_Execution` | T1204.002, T1059.005 | main |
| `Office_Macro_Payload_Download` | T1059.005, T1105 | main |
| `PDF_AutoLaunch_Action` | T1204.002 | main |
| `Embedded_Executable_In_Document` | T1027.009, T1204.002 | main |
| `Equation_Editor_Object_In_RTF`, `Equation_Editor_Object_In_Office_Binary` | T1203 (CVE-2017-11882 and relatives) | main |
| `LNK_Shortcut_Runs_Script_Host` | T1204.002, T1059 | main |
| `HTA_Application_With_Script_Execution` | T1218.005 Mshta | main |
| `Script_Encoder_Encoded_Block` | T1027.010 | main |
| `OneNote_Embedded_Script_Or_Program` | T1204.002, T1566.001 | main |
| `LOLBin_Download_Command` | T1105, T1218 System Binary Proxy Execution | main |
| `PowerShell_Download_Cradle` | T1059.001, T1105 | main |
| `PowerShell_Defender_Tampering` | T1562.001 Disable or Modify Tools | main |
| `Ransomware_Shadow_Copy_Deletion` | T1490 | main |
| `Ransomware_Boot_Recovery_Tampering` | T1490 | main |
| `Ransomware_Stops_Services_And_Processes` | T1489 Service Stop | main |
| `Ransomware_Safe_Mode_Boot` | T1562.009 Safe Mode Boot | main |
| `Event_Log_Clearing` | T1070.001 Clear Windows Event Logs | main |
| `Ransomware_Encryptor_Target_Extensions` | T1486, T1083 File and Directory Discovery | main |
| `Ransom_Note_Tor_Negotiation`, `Ransom_Note_Language` | T1486 (the note that comes with it) | main |
| `Crypto_Ransom_Extortion_Combo`, `Bitcoin_Address_With_Payment_Context` | T1486, T1657 Financial Theft | main |
| `ClickFix_Paste_And_Run_Lure` | T1204.004 Malicious Copy and Paste | #97 |
| `Internet_Shortcut_Remote_Payload` | T1204.002, T1105 | #97 |
| `Search_MS_Remote_WebDAV_Location` | T1204.002, T1566.002 | #97 |
| `MSC_Console_Runs_Script_Or_Command` | T1218.014 MMC | #97 |
| `ESXi_VM_Shutdown_Before_Encryption` | T1489, T1486 | #97 |
| `Data_Theft_Extortion_Note` | T1657 | #97 |
| `PowerShell_Recursive_File_Encryption` | T1486, T1059.001 | #108 |
| `Python_Recursive_File_Encryption` | T1486, T1059.006 Python | #108 |
| `WSH_Script_File_Encryption` | T1486, T1059.005, T1059.007 | #108 |
| `Boot_Record_Overwrite_With_Ransom_Screen` | T1561.002 Disk Structure Wipe | #108 |
| `Reflective_Loader_In_Memory` (memory) | T1620 Reflective Code Loading | #120 |
| `Ransom_Note_Text_In_Memory` (memory) | T1486 | #120 |
| `Aegis_Memory_Test_Marker` (memory) | None: a harmless marker for the memory-scan tests | #120 |

## 3. Runtime protection and response

These watch running processes rather than files. See
`docs/RUNTIME_PROTECTION.md` (in the runtime PRs) for how each one decides.

| Check | Technique | What happens | PR |
|---|---|---|---|
| Guard: encrypted-looking writes at ransomware speed (10 in 10 s) | T1486 | Stops the writer, keeps last good copies | #103 |
| Guard: ransom note plus encrypted-looking writes (3) | T1486 | Stops the writer | #103 |
| Guard event sources: fanotify (Linux), ETW (Windows), FSEvents (macOS fallback), Endpoint Security (macOS, designed and helper built) | Same as above | Attribute each write to a process | #103, #109, #118, #119 |
| Guard: command line that deletes shadow copies or backups (`vssadmin`, `wmic shadowcopy`, `wbadmin`, `bcdedit`) | T1490 | One such command trips it | #110 |
| Guard: shadow copies deleted through WMI | T1490, T1047 Windows Management Instrumentation | Trips | #115 |
| Guard: shadow copies deleted through the VSS API | T1490 | Trips | #115 |
| macOS Endpoint Security: local Time Machine snapshot removal | T1490 | Designed with the helper; needs Apple's entitlement | #119 |
| Guard: files encrypted over an SMB share by a remote client | T1486 over T1021.002 SMB/Windows Admin Shares | Reports the remote session and can close it | #116 |
| Fileless: program run from memfd (Linux) | T1620 | Trips on its own | #120 |
| Fileless: `rundll32` running `javascript:` | T1218.011 Rundll32 | Trips on its own | #120 |
| Fileless: `regsvr32` scriptlet from a URL | T1218.010 Regsvr32 | Trips on its own | #120 |
| Fileless: assembly loaded from base64 in PowerShell | T1620, T1059.001 | Trips on its own | #120 |
| Fileless: encoded PowerShell, download-and-run, `mshta`, `certutil`, `bitsadmin` | T1059.001, T1027.010, T1218.005, T1105, T1197 BITS Jobs | Marks the process as a suspect (trips at 3 files) | #120 |
| Fileless: executable memory without a file, RWX memory | T1055 | Logged only (JIT runtimes have plenty) | #120 |
| Canary files | T1486 | A changed, renamed or deleted canary raises the alarm | main |
| Tamper protection: the agent's service stopped, killed or frozen | T1562.001 Disable or Modify Tools | Restarts it and raises an alert | #113 |
| Mailbox watch | T1566.001, T1566.002 | Scans new mail and attachments | main |
| Containment (suspend or kill), file recovery, shadow-copy recovery | Response, not detection (D3FEND: Process Termination, File Restoration) | | main, #104, #110 |

## 4. Gaps

What the project does not detect today, so nobody reads more into the tables
above than is there.

- **Initial access other than phishing files.** No coverage of exploited
  public services (T1190), valid accounts (T1078) or remote services used to
  get in (T1133). Only the SMB encryption itself is seen (#116), not the login.
- **Persistence.** Run keys (T1547.001), scheduled tasks (T1053.005), services
  (T1543.003) and startup folders are not watched at run time; only static
  hints inside files.
- **Privilege escalation and credential access.** Nothing for T1068, T1003
  (LSASS dumping) or T1555. The PE import checks do not target these.
- **Discovery and lateral movement.** T1083 only through one YARA rule;
  nothing at run time for T1018, T1135 or T1021 (other than SMB in #116).
- **Exfiltration before encryption.** Double extortion's theft step (T1041,
  T1567) is not watched; only the extortion note is matched (T1657).
- **Wipers.** The guard counts encrypted-looking writes. A wiper that deletes
  or truncates files (T1485 Data Destruction) or overwrites with zeros does not
  trip it. Disk structure wiping (T1561.002) is matched only statically (#108).
- **Defacement.** Wallpaper or lock-screen changes (T1491.001) are not watched.
- **Linux and ESXi impact at run time.** VM shutdown (T1489, T1529) is matched
  only in files (#97); the Linux guard does not watch `esxcli` or `vim-cmd`.
- **Very fast encryptors.** A process that finishes the whole folder in tens of
  milliseconds finishes before a notification-based guard can act. Only a
  blocking hook (fanotify permission events, a Windows minifilter, Endpoint
  Security `AUTH` events) would prevent that; the minifilter is designed but not
  built. File recovery is the fallback.
- **Blinding the agent with detection content.** Rule packs install only with
  an Ed25519 signature from a configured key (`core/rulepack.py`), so a
  tampered pack is refused (T1562.001 against Aegis itself). The console does
  not send rules to agents today; distributing signed packs through it is a
  queued item. Anyone who can write the user's data folder can still edit the
  allowlist (see `docs/THREAT_MODEL.md`, section 5).
- **Measured coverage.** Every mapping above is by design and checked with
  harmless simulators and inert examples. None has been measured on real
  malware yet; that waits for the VM test.
