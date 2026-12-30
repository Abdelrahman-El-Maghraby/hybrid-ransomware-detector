# Evaluation dataset plan

For re-collecting the labelled dataset that `tools/evaluate.py` measures. Part 1
lists what the scanner inspects, taken from the code (v4.7.0; the extension list
was checked again against 4.8). Part 2 is the
collection plan. Collect, unpack and run everything **inside the isolated analysis
VM**; nothing here downloads anything. Only hashes, labels and results leave the
VM.

## Part 1: what the scanner inspects, by layer

**Supported extensions** (`engine/config.py`, `SUPPORTED_EXTENSIONS`):
`.pdf .docx .doc .docm .dotx .dotm .dot .rtf .xlsx .xlsm .xls .xlsb .xltx .xltm .xlt
.xlam .xla .xlm .pptx .pptm .ppt .potx .potm .pot .ppsx .ppsm .pps .ppam .ppa .sldm .one .chm .txt
.eml .msg .html .htm .shtml .xhtml .svg .zip .7z .rar .tar .tgz .gz .iso .img .pkg
.xz .bz2 .txz .tbz .tbz2 .jar .msix .appx .msixbundle .appxbundle .cab .arj .ace .vhd .vhdx
.mpkg .dmg .js .jse .vbs .vbe .wsf .wsh .hta .ps1 .psm1 .bat .cmd .sh .command .lnk
.url .msc .library-ms .settingcontent-ms .scf .iqy .csv .rdp .reg .sct .jnlp .appinstaller
.exe .dll .scr .cpl .sys .com .pif .msi .xll .elf .jpg .jpeg .png .gif .bmp
.webp`.

Folder scans, the folder monitor, `tools/evaluate.py` and `tools/calibrate_weights.py`
pick files by one rule (`engine/file_types.py`): the extension is in the list, or the
first bytes show a Windows program or installer, a Linux program, a shortcut, a OneNote or
CHM file or a shell script under another name. Images are left out of folder scans by
default but are scanned when uploaded, inside archives and e-mails, and by both tools.

**Every file** goes through `hashes`, `allowlist`, `local-db` (MD5 list), `fuzzy`
(TLSH / ssdeep), `yara`, `integrity` and `ml` (except archives and mail), plus
`llm`, `virustotal` and `sandbox` when configured.

| Layer | Applies to (extension) | Recognised by (format) | Looks for |
|---|---|---|---|
| integrity | every file; expected formats for documents, archives and images | magic bytes: pdf, rtf, zip (OOXML), ole, 7z, rar, jpeg / png / gif / bmp / webp; executables pe, elf, macho, lnk, shebang script | a disguised executable (format does not match the extension), payloads appended after an image, ransom extensions (`.locked`, `.lockbit`, `.djvu`, ...), encrypted content, legitimate vaults (kdbx, pgp, age, LUKS, openssl enc) |
| pe | any extension | `MZ` + `PE\0\0` header | sections, entropy, packers, imports incl. delay-loaded (injection chain, encrypt + walk + write), recovery-inhibition commands, overlays, signature presence |
| elf | any extension | `\x7fELF` | sections, packing, behaviour categories |
| macro | every Office extension (`engine/office_types.py`) | OLE / OOXML (oletools) | VBA auto-exec and suspicious keywords, VBA stomping, Excel 4.0 (XLM) macros, IOCs |
| relationships | OOXML (`.docx .docm .dotx .dotm .xlsx .xlsm .xltx .xltm .pptx .pptm ...`), `.rtf` (and RTF saved as `.doc` / `.dot`) | OOXML `.rels`, RTF | remote templates, external OLE links (CVE-2017-0199), Follina-style references |
| prompt-guard | OOXML, `.xls`, `.pdf`, web files (text) | text extraction | hidden content and prompt-injection text |
| qr | images, OOXML (embedded media), `.pdf` | image decoding (zbar) | QR codes, their URLs (shorteners, credential phishing) |
| embedded | content-detected: OneNote, CHM, MSI, encrypted Office, XLL; OLE objects in `.doc .xls .ppt` | magic / OLE CLSID / `xlAutoOpen` export | scripts and programs embedded in OneNote / CHM / MSI, encrypted documents, Excel add-ins |
| script | `.js .jse .vbs .vbe .wsf .wsh .hta .ps1 .psm1 .bat .cmd` | extension | download, execution, obfuscation and recovery-inhibition markers |
| script | `.library-ms .settingcontent-ms .url .scf .iqy .csv .rdp .reg .sct .jnlp .appinstaller` | extension and action fields | remote folders, icon loads, commands, sign-in entries, executable spreadsheet formulas, redirected resources and remote packages |
| shortcut | any extension | header of 76 bytes with the class number of shortcuts | what it starts and with which words, targets that contradict each other, hidden commands, data carried inside |
| text | `.txt`; web pages, documents, mails and files of no other kind when the demand names an address, a page or an ID | bounded text | encryption claims and recovery demands in English, French, German, Portuguese and Spanish |
| web | `.html .htm .shtml .shtm .xhtml .xht .mht .mhtml .hta .svg` | extension, and the page as a browser decodes it | HTML / SVG smuggling, embedded payloads, phishing forms |
| archive | `.zip .jar .msix .appx .msixbundle .appxbundle`, `.tar .tgz .gz .txz .tbz .tbz2 .xz .bz2`, `.7z`, `.rar`, `.cab .arj .ace`, `.iso .img .vhd .vhdx`, `.pkg .mpkg`, `.dmg` | extension **and** magic must agree | members (scanned by every layer, nested to the limits), encrypted members (tries passwords from the delivery mail), zip slip, zip bombs, executables in archives |
| mail | `.eml`, `.msg` (Outlook OLE or RFC 822) | MIME / OLE | SPF / DKIM / DMARC, spoofing, risky attachments (scanned as members), forwarded items |
| emulation | `.js .jse` (off by default) | box-js | URLs fetched, files written, commands run |

Folder scans also select plain text for static recovery-demand checks.
Compressed tar suffixes include `.tar.gz`, `.tar.xz` and `.tar.bz2`. A JAR
manifest naming an included class supplies entry-point evidence. The scanner
does not run the class or install a package. CAB, ARJ and UDF-only discs
require a local 7-Zip decoder. Of a multi-volume cabinet, ARJ or ACE archive
only the given part is read, and the result is partial. ACE support checks
headers and stored data. Compressed, locked and unsupported entries remain
explicit gaps. Standalone VHD and VHDX files can be checked without mounting
them, up to 64 TiB on paper and 1,000 MiB of data. FAT and NTFS reads require
local 7-Zip, exFAT does not. Disk chains, log replay and unsupported sector
layouts remain outside this inspection.

## Part 2: collection plan

Suggested `file_type` values follow MalwareBazaar's file-type naming; check the
exact value with the API (`query=get_file_type`) before bulk queries. Tags are
free-form on MalwareBazaar; families are its `signature` field
(`query=get_siginfo`). Counts are a target, not a minimum; see "How many" below.

| File type | Malicious samples (MalwareBazaar `file_type` / tags / families) | Benign samples (public source) | Count (mal / benign) |
|---|---|---|---|
| **Windows executable (PE)**<br>`.exe` | `file_type`: exe<br>tags: ransomware, loader, stealer, packed, UPX<br>families: LockBit, Conti, BlackCat (ALPHV), Akira, Phobos, STOP/Djvu, Babuk, Royal, Medusa; loaders/RATs: GuLoader, AgentTesla, Formbook, Remcos, AsyncRAT, Lumma | Open-source Windows releases (GitHub releases, Chocolatey packages, PyPI/npm Windows binaries); programs from a clean Windows VM (keep in the VM)<br>*Main PE layer type. Keep any one family under about 15 % of the malicious set.* | 400 / 800 |
| **Windows DLL (PE)**<br>`.dll` | `file_type`: dll<br>tags: loader, dll-sideloading, ransomware<br>families: QakBot, IcedID, Bumblebee, DarkGate, Latrodectus, PikaBot, Emotet (DLL era) | DLLs from the same open-source releases; System32 of a clean Windows VM | 150 / 400 |
| **Screen saver / Control Panel item (PE)**<br>`.scr, .cpl` | `file_type`: scr, cpl<br>tags: scr, cpl, phishing<br>families: AgentTesla, Formbook, Remcos (often shipped as .scr) | System32 *.scr / *.cpl of a clean Windows VM<br>*Rare: 30 of each is enough.* | 60 / 60 |
| **Windows driver (PE)**<br>`.sys` | `file_type`: sys<br>tags: driver, BYOVD, rootkit<br>families: vulnerable drivers used to kill EDR (BYOVD), rootkits | System32\drivers of a clean Windows VM | 40 / 100 |
| **Linux executable (ELF)**<br>`.elf (content-detected)` | `file_type`: elf<br>tags: elf, ransomware, ESXi, botnet, Mirai<br>families: LockBit Linux/ESXi, Royal, Akira ESXi, BlackCat ESXi, Babuk ESXi, RansomEXX; Mirai, Gafgyt, XorDDoS, Tsunami | Binaries from Debian/Ubuntu packages and the Alpine minirootfs, BusyBox<br>*Measured by content: evaluate.py counts .elf samples.* | 200 / 400 |
| **Legacy Office (OLE)**<br>`.doc, .xls, .ppt` | `file_type`: doc, xls, ppt<br>tags: macro, XLM, VBA, CVE-2017-11882, Emotet<br>families: Emotet, Dridex, QakBot, IcedID (macro waves); Equation Editor exploits (CVE-2017-11882) | GovDocs1 (Digital Corpora), NapierOne<br>*Macro, embedded-object and integrity layers.* | 150 / 300 |
| **Office Open XML**<br>`.docx, .xlsx, .pptx` | `file_type`: docx, xlsx, pptx<br>tags: remote template, CVE-2017-0199, Follina, CVE-2022-30190, QR, phishing<br>families: remote-template droppers, Follina (CVE-2022-30190) documents, QR-code phishing documents | GovDocs1, NapierOne, Common Crawl document corpora<br>*Relationship, prompt-guard and QR layers.* | 150 / 400 |
| **Macro-enabled Office**<br>`.docm, .dotm, .xlsm, .pptm` | `file_type`: docm, xlsm, pptm, dotm<br>tags: macro, VBA, AutoOpen<br>families: Emotet, QakBot, Dridex, Ursnif, Hancitor | Hard to find benign: vendor templates, VBA projects on GitHub, your own macro workbooks<br>*Benign macro files are the main false-positive risk: collect as many as possible.* | 150 / 150 |
| **Rich Text Format**<br>`.rtf (incl. RTF saved as .doc)` | `file_type`: rtf<br>tags: CVE-2017-11882, CVE-2017-0199, OLE, rtf<br>families: Formbook / AgentTesla loaders via Equation Editor exploits, remote-OLE RTF | GovDocs1, LibreOffice and Apache Tika test corpora<br>*Relationship and embedded layers.* | 100 / 150 |
| **PDF**<br>`.pdf` | `file_type`: pdf<br>tags: phishing, QR, js, pdf<br>families: phishing lures (credential and QR phishing), JavaScript PDFs, PDFs that drop or link payloads | GovDocs1, arXiv papers, Common Crawl PDF corpus (Digital Corpora CC-MAIN PDF set), SEC EDGAR filings<br>*Most common benign type in real traffic: keep the benign set large.* | 300 / 1000 |
| **ZIP archive**<br>`.zip` | `file_type`: zip<br>tags: zip, password protected, phishing<br>families: delivery archives holding loaders, scripts or LNK files | Archives you build from the benign documents; software archives from GitHub releases<br>*Do NOT count MalwareBazaar's own download wrapper (zip, password 'infected'): extract it in the VM first.* | 100 / 200 |
| **7-Zip / RAR archive**<br>`.7z, .rar` | `file_type`: 7z, rar<br>tags: rar, 7z, password protected<br>families: same delivery families, often password-protected with the password in the e-mail | Archives you build (7-Zip, RAR) from benign files; open-source releases shipped as .7z<br>*Include RAR5 and RAR4, encrypted and not.* | 100 / 100 |
| **Disk image**<br>`.iso, .img` | `file_type`: iso, img<br>tags: iso, img, HTML smuggling<br>families: QakBot, IcedID, Bumblebee, BazarLoader (2022 ISO/LNK wave) | Small Linux netinstall ISOs, FreeDOS images<br>*Large images: keep under the archive size limits or expect partial scans.* | 50 / 50 |
| **macOS installer**<br>`.pkg, .mpkg, .dmg` | `file_type`: pkg, dmg<br>tags: macOS, stealer, dmg<br>families: Atomic Stealer (AMOS), Cuckoo, Poseidon, Banshee, Cthulhu | Open-source macOS apps from GitHub releases (DMG / PKG) | 50 / 50 |
| **E-mail**<br>`.eml, .msg` | `file_type`: eml, msg (few on MalwareBazaar)<br>tags: phishing, malspam<br>families: malspam carrying any of the payload families above | SpamAssassin public corpus (ham), Enron e-mail dataset; Outlook .msg test files of open-source MSG parsers<br>*Malicious mail: the public phishing_pot repository (real phishing .eml) and malspam on MalwareBazaar. About 30 of each count is .msg.* | 180 / 330 |
| **HTML**<br>`.html, .htm` | `file_type`: html, htm<br>tags: HTML smuggling, phishing, html<br>families: HTML smuggling droppers (QakBot, Duck), credential-phishing pages | Common Crawl pages, saved web pages | 150 / 500 |
| **SVG image**<br>`.svg` | `file_type`: svg<br>tags: svg, smuggling, phishing<br>families: SVG smuggling and phishing attachments | Wikimedia Commons, open icon sets (Material Icons, Font Awesome)<br>*Web layer.* | 50 / 200 |
| **JScript / encoded JScript**<br>`.js, .jse` | `file_type`: js, jse<br>tags: js, WSH, Gootloader, JScript<br>families: Gootloader, WSHRAT, Vjw0rm, STRRAT droppers | npm packages (Node.js, not WSH - still useful benign JavaScript), Windows Script Host samples<br>*Script layer (and emulation when enabled).* | 150 / 300 |
| **VBScript / encoded VBScript**<br>`.vbs, .vbe` | `file_type`: vbs, vbe<br>tags: vbs, VBScript, loader<br>families: AsyncRAT and Remcos VBS loaders, DarkGate | Sysadmin VBScript collections on GitHub | 100 / 150 |
| **PowerShell**<br>`.ps1` | `file_type`: ps1<br>tags: PowerShell, loader, obfuscated<br>families: PowerShell loaders and stagers (e.g. Lumma, AsyncRAT droppers), Invoke-Obfuscation output | PowerShell Gallery modules, GitHub admin scripts | 120 / 300 |
| **Batch**<br>`.bat, .cmd` | `file_type`: bat, cmd<br>tags: bat, cmd, batch<br>families: batch droppers, BatCloak/BatchShield-obfuscated loaders, ransomware helper scripts (vssadmin, bcdedit) | Build and admin scripts from open-source repositories<br>*Recovery-inhibition rules apply.* | 80 / 200 |
| **Windows Script File / HTA**<br>`.wsf, .hta` | `file_type`: wsf, hta<br>tags: hta, wsf, mshta<br>families: HTA droppers, Kimsuky / APT HTA lures | Windows SDK and sysadmin samples<br>*Rare: 30 of each is enough.* | 60 / 50 |
| **OneNote**<br>`.one` | `file_type`: one<br>tags: OneNote, one<br>families: AsyncRAT, QakBot, IcedID (early-2023 OneNote wave) | Notebooks you create yourself; Microsoft templates<br>*Embedded layer (content-detected).* | 50 / 30 |
| **Compiled HTML Help**<br>`.chm` | `file_type`: chm<br>tags: chm<br>families: APT37 and other CHM lures | Help files shipped with software (for example 7-Zip, older Python for Windows) | 30 / 50 |
| **Windows Installer**<br>`.msi` | `file_type`: msi<br>tags: msi, DarkGate, Matanbuchus<br>families: DarkGate, Matanbuchus, fake-installer campaigns | Open-source MSI installers (7-Zip, Node.js, PowerShell, Git for Windows)<br>*Embedded layer (CLSID-detected).* | 50 / 100 |
| **Excel add-in (XLL)**<br>`.xll` | `file_type`: xll<br>tags: xll, Excel-DNA<br>families: AgentTesla, Formbook and Dridex XLL droppers | Excel-DNA sample add-ins on GitHub<br>*Rare on both sides.* | 30 / 20 |
| **Images (QR, polyglots)**<br>`.jpg, .jpeg, .png, .gif, .bmp, .webp` | `file_type`: jpg, png, gif<br>tags: QR, steganography, polyglot<br>families: QR-phishing images; images with an appended executable | Open Images / Wikimedia Commons photos; QR codes you generate for benign URLs<br>*Not in folder scans by default, but evaluate.py includes them. Generated QR images with test URLs can stand in for malicious QR samples.* | 30 / 500 |
| **Ransomware artefacts (optional)**<br>`encrypted files, ransom notes (.locked, .lockbit, .djvu, ...)` | `file_type`: -<br>tags: -<br>families: output of real ransomware runs | NapierOne (includes ransomware-encrypted copies of benign files)<br>*Tests the integrity layer's encrypted-file and ransom-extension checks; not executable.* | 50 / 50 |
| **Total** | | | **3130 / 6940** |

## Before you collect

1. **Files recognised by content.** `tools/evaluate.py` measures a file when its
   extension is supported **or** its content is a format the engine analyses
   whatever the name: PE, ELF, Windows shortcut (LNK), OneNote, CHM, MSI, shell
   script. So `<sha256>.elf`, `.lnk` and extension-less samples are measured; the
   summary lists them ("Recognised by content").
2. **Unwrap MalwareBazaar downloads.** Each sample arrives in a ZIP with the
   password `infected`. Extract it in the VM; do not put the wrapper ZIPs in the
   malicious folder, or every "zip" result is the same password-protected wrapper.
3. **Labels file.** `--labels` expects `sha256,type,family` (SHA-256 in column 1,
   family in column 3). MalwareBazaar's CSV export has the SHA-256 in column 2:
   convert it.
4. **Folder layout.** `--malicious` and `--benign` take folders; the first
   sub-folder name becomes the "group" in the report, so one folder per file type
   (for example `malicious/pdf/`, `benign/pdf/`) gives per-type tables directly.
5. **No duplicates across labels.** The tool counts each SHA-256 once and drops
   files labelled both malicious and benign; check the summary's duplicate line.

## How many, and how to split

* With **n** samples, a detection rate near 90 % is known to about
  ±1.96·√(0.09/n): n = 30 gives ±11 points, n = 100 ±6, n = 400 ±3. The rarer
  types (30 to 60) give a rough rate only; the common delivery types (PE, PDF,
  Office, HTML, scripts) get 100 to 400.
* **False positives matter more than misses** in real traffic, so the benign
  sets are larger (about 2:1 overall, more for PDF and Office). A 0.5 % false-alarm
  rate needs about 1,000 benign files of a type to be seen at all.
* **Families:** at least 5 per type where they exist, and no family above about
  15 % of a type, so one family does not decide the rate.
* **Split:** measure with `tools/evaluate.py --split test` after any weight
  calibration (`tools/calibrate_weights.py --split calibration`): the split is
  grouped by family, so the rates are on families the weights never saw.
* **Recency:** prefer samples from the last 12 to 18 months for delivery types
  (lures change), but keep some older ones for regression (macro era, ISO wave).

Totals of the table: about 3,100 malicious and 6,900 benign files.

## Part 3: reproducible evaluation procedure

No detection or false-positive rate has been measured yet (findings M1/X1). Every
step below runs **inside the isolated analysis VM**, needs a separate owner
authorisation, and keeps only hashes, labels and the two output files.

1. **Freeze the inputs before scanning.** Record the code commit, the rule-pack
   version, the configuration (`--with-vt` / `--with-llm` off for an engine-only
   result), and a manifest of every file's SHA-256, label, type folder and family.
   Nothing in the manifest may change after the first scan.
2. **Independent test data.** Calibrate weights only with
   `tools/calibrate_weights.py --split calibration`; report rates only from
   `tools/evaluate.py --split test`. Do not change rules, weights or thresholds
   after looking at test-split results; a change starts a new run with a new
   manifest. Benign files must not come from the projects whose files were used
   to write or tune a rule (for example the synthetic examples in `tests/`).
3. **Hash deduplication.** The tool counts each SHA-256 once and leaves out files
   labelled both ways; record the summary's duplicate and conflict counts.
   Near-duplicates (the same sample repacked) are not caught by hashing: the
   family grouping below is what keeps them on one side.
4. **Family leakage.** The split is grouped by family for malicious files, so the
   label file must cover them: the summary's "Family labels and split leakage"
   section gives the share without a label (each such file is its own group) and
   any family above 15 % of the malicious files. Normalise family aliases (for
   example `LockBit` / `LockBit3` / `lockbit_black`) in the label file before the
   run; the tool lower-cases names but cannot merge aliases. Benign files are
   grouped by hash only, so several versions of one program can fall on both
   sides; keep one version per program or accept and record that limitation.
5. **Per-format and per-family results.** Keep one sub-folder per file type; the
   summary breaks the rates down by type, by family and by folder. Report each
   type with its sample count and the ±1.96·√(p(1−p)/n) interval; do not merge
   types into one headline number.
6. **Incomplete scans.** Report the "Scan completeness" table and the "Rates on
   complete scans only" table next to the main rates, and the worst case that
   counts errors and time-outs as misses. A partial, locked or failed scan is not
   a detection or a clean result; list how many there were per type.
7. **False positives.** The benign corpus must include the administration cases
   that the documented ambiguities depend on: backup pre-freeze and service
   scripts, event-log maintenance scripts and backup or encryption utilities
   (S-Y1, S-Y4), plus ordinary documents per type. Report the false-alarm rate per
   type at each threshold and every false alarm with its indicators (the summary
   lists them).
8. **Record, do not round up.** Keep `results.csv` and `summary.md` with the
   manifest and the commit. A rate measured on one corpus describes that corpus;
   state the corpus, the date and the configuration with every number.
