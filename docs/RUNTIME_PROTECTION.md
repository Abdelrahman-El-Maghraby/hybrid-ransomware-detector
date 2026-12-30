# Runtime protection: design and status

Runtime protection watches **which process writes which file** in the protected
folders and stops a process that behaves like ransomware **while it runs**.
It fills the gap the README's Limitations section names: the canaries fire about
a second after a decoy changes, and folder monitoring scans a file only after it
was written; neither knows who wrote it.

Status (this pull request):

| Platform | Event source | State |
|---|---|---|
| Linux, root | fanotify (kernel names the writer) | **Built and tested** (CI runs it as root) |
| Linux, not root | file events + open-files lookup (`/proc`) | Built and tested, best effort |
| Windows | file events + open-files lookup (`core/open_files.py`) | Built and tested, best effort |
| Windows, administrator | ETW kernel-file provider (kernel names the writer) | **Built and tested** (CI runs it on the Windows runner, as administrator) |
| Windows | minifilter driver (blocks before the write) | **Designed only** (below) |
| macOS | FSEvents + libproc sampling (`fsevents` source) | **Built and tested** in macOS CI with the simulator, best effort (3.5) |
| macOS | FSEvents + `lsof` lookup (`watchdog` source) | Built and tested, best effort |
| macOS | Endpoint Security helper (`endpointsecurity` source) | **Built**; compiles, signs ad-hoc and refuses cleanly in macOS CI (`not_privileged`, since the runner is not root). Kernel events untested until Apple grants the entitlement (3.4, docs/MACOS_ENDPOINT_SECURITY.md) |

File recovery (section 7) keeps the last good copy of each protected file, so
the files encrypted before the stop can be brought back.

It is off by default (`RUNTIME_GUARD=1` turns it on in background mode) and
belongs to the desktop builds only: like the canary containment, its modules are
left out of the server image and refused by the production profile.

## 1. What is judged

For each process, over a sliding window (`RUNTIME_GUARD_WINDOW_SECONDS`, 10 s):

- **Encrypted-looking writes.** A file the process finished writing whose first
  64 KiB is random (`looks_encrypted`, the same test the canaries use), has no
  known format header (`detect_format() == "unknown"`) and is not a legitimate
  encrypted container (KeePass, age, LUKS, OpenPGP, `openssl enc`). A copied
  photo, video or archive is random but keeps its header, so it does not count.
  The same file written many times counts once.
- **Ransom-note writes.** A file whose name matches the ransom-note pattern the
  canaries already use (`RANSOM_NOTE_RE`).

A process trips when, within the window, it wrote
`RUNTIME_GUARD_ENCRYPTED_FILES` (10) distinct encrypted-looking files, or a
ransom note and `RUNTIME_GUARD_NOTE_FILES` (3) of them. The verdict carries the
rate (files per second) and the file list.

Several processes that stay below that line one by one are counted together too
(CR-132): twice as many files (20) within the window, or a ransom note and 3 files,
raise an alert. **Nothing is stopped then**, because no single process is proven to be
the encryptor. An encryptor with many workers works like that, and so does a script
that starts an encryption tool once for each file.

These are **new thresholds of this layer only**. No existing detection weight,
threshold, YARA rule or the result schema is used or changed. They are
starting values to tune; they were checked against a simulator and benign write
patterns, not against real ransomware (RELEASE_READINESS M1).

Plain writes (a build, `git checkout`, a copy of documents) never count, however
fast. An archive tool extracting random-looking members without headers *can*
count; that is the main false-alarm risk, and why the default action is a
reversible **suspend** and `RUNTIME_GUARD_EXCLUDE` names programs never to stop.

## 2. What happens on a trip

1. The process is **suspended** (SIGSTOP / `NtSuspendProcess`), or killed with
   `RUNTIME_GUARD_MODE=terminate`, then its child processes. The writer itself
   is stopped first, before the full process table is read, because every
   millisecond counts here.
2. The containment rules of the canary response apply unchanged: this tool and
   its parents, PIDs 0, 1 and 4, the protected system, indexing and antivirus
   names, other users' processes, and root's system binaries are never stopped;
   the PID-reuse check runs just before the signal. A protected name counts only
   when the program runs from a system folder (Windows: `System32`, `SysWOW64`,
   `SystemApps`, `explorer.exe` in the Windows folder, the Defender folders;
   Linux: `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`; macOS: `/System`,
   `/usr/libexec`, `/usr/sbin`, `/usr/bin`, `/sbin`, `/Library/Apple`), so
   ransomware that calls itself `svchost.exe` or `systemd` from a user or temp
   folder (ATT&CK T1036.005) is stopped like any other writer. When the path
   cannot be read the name alone still protects, because stopping a real system
   process is worse. Names added with `extra_protected` protect by name alone.
3. The suspension is recorded in the containment state file, so
   `--resume-pid PID` (or `all`) undoes it after a false alarm, as for the canaries,
   and the program is then left alone for as long as it lives. A suspended program
   that runs again in any other way was resumed by another program (`fg` in a
   terminal counts as one): it is judged again, suspended a second time, and killed
   at its third trip, also in `suspend` mode (CR-128).
4. An alert of the new kind `runtime` goes through the alert outbox to every
   configured channel (webhook and e-mail), like a canary trip. It carries the
   process name and PID, the action taken and the file paths, never content.
5. Actions in `RUNTIME_GUARD_RESPONSE` run afterwards, with the same names as
   `CANARY_RESPONSE` (`lock_folders`, `network_off`, `controlled_folder_access`,
   `script`).

## 3. Event sources

### 3.1 Linux: fanotify (built)

`core/runtime_sources.FanotifySource` uses the kernel's fanotify API through
`ctypes` (no new dependency):

- `fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, O_RDONLY)` and
  one `fanotify_mark(FAN_MARK_FILESYSTEM, FAN_CLOSE_WRITE)` per protected folder
  (falling back to `FAN_MARK_MOUNT` on kernels before 4.20). Events outside the
  protected folders are dropped by path before any content is read.
- Each `FAN_CLOSE_WRITE` event carries the **writer's PID** and an open
  descriptor to the file. The content check reads through that descriptor
  (`pread`), so a rename or a replaced name between the write and the check
  cannot redirect it. The descriptor is closed at once.
- Events are judged in small batches (four at a time), so a trip does not wait
  for a backlog of hundreds of events.
- Needs `CAP_SYS_ADMIN` (in practice root). Without it, `auto` falls back to
  the best-effort source and the configuration check says so.

Not used yet, and why:

- **Permission events** (`FAN_CLASS_CONTENT` with `FAN_OPEN_PERM`) would let the
  guard hold a write until it decides. They make every `open()` on the marked
  file system wait for this process, so a stall or a crash here freezes the
  machine. That needs a watchdog and much more testing than this change.
- **Rename and delete events** (`FAN_RENAME`, `FAN_DELETE` with
  `FAN_REPORT_DFID_NAME`, Linux 5.17+) report a directory handle instead of a
  descriptor, which must be resolved with `open_by_handle_at`. Encryptors that
  write `x.docx.locked` and delete `x.docx`, or overwrite `x.docx` in place, are
  both already seen through the close-after-write event, so this is a later
  refinement.
- **eBPF** (a probe on `vfs_write` / `security_file_permission`) can see writes
  before close and can be faster, but it needs a BPF toolchain (bcc or libbpf
  with CO-RE), kernel BTF, and the same root rights. fanotify needs nothing beyond
  the C library and is enough for a first version.

### 3.2 Every platform: file events plus looks at open files (built, best effort)

`WatchdogSource` takes file-system events from `watchdog` (inotify, FSEvents,
ReadDirectoryChangesW). They say what changed and not who did it, so the writer is
worked out from the files that programs have open:

1. An ordinary change goes to file recovery (section 7) at once, without a writer. No
   open file is looked at.
2. A file that looks encrypted, or has the name of a ransom note, waits up to 10 s for
   its writer. While such files come in, the source looks which process has which file
   open: every 0.2 s, and up to every 0.05 s once three of them wait. Looks take at most
   half of the time.
3. An open file alone shows nothing: Word has every document open that is on the screen
   (CR-50). A **proof** is a file that a process had open for writing, has let go of, and
   that waits here since then. Windows does not say whether a program reads or writes;
   there the file must have been changed after it was seen open.
4. The process with the most proofs, two at least, is the writer of all that waits.
   Windows also tells how many bytes a process has written: when that cannot be all, only
   the files of the proofs are its work. A look that failed is no proof against anybody.

5. After two seconds without attribution, the main watcher also reports the
   change once to a separate history, using its original time. The same rules
   for distinct encrypted-looking paths, notes and the configured window apply.
   A burst raises an **alert only** (at most one per window). The webhook uses
   PID 0 to mean unknown and mode `alert_only`. No process or session is stopped,
   no response action runs and no recovery copy is removed for this alert.
   Later proof can still identify a writer and trigger normal containment.
   The parallel Windows SMB observer does not duplicate these local alerts.

Unrelated writers can contribute to the same unidentified burst, including
legitimate jobs producing headerless random data. Missing file events and files
changed back before observation can still hide activity. This fallback cannot
identify the writer on its own.

Who has a file open comes from `/proc` on Linux, `lsof` on macOS (3.5 replaces it) and
`core/open_files.py` on Windows, through the lookup that the canary containment uses too
(`core/containment.look_up_holders`). Processes the guard would never stop (critical, system,
indexing and antivirus processes running from their system folders) are left out, so an
antivirus scanning the same new files does not hide the writer. No special rights are
needed, and it is the fallback everywhere.

**On Windows the question must not get in anybody's way.** The documented way to ask, the
Restart Manager, opens each file for itself alone for a moment, and a program that opens or
saves the file in that moment fails: 11 of every 1,000 saves did where a program replaces the
old file (CR-49). `core/open_files.py` opens a file for its attributes only, which no sharing mode
refuses, and asks for a filter oplock, which is granted only when nobody else has the file
open. Only for a file in use it asks which processes have it open
(`NtQueryInformationFile`, class 47); Microsoft reserves that for the system, so an answer
that does not come means "not known". The guard also reads changed files in a way that
lets other programs rename and delete them meanwhile.

**A busy computer.** An encryptor may keep every processor busy, and then holds the guard up,
too. On Windows the guard's thread therefore comes one step before those of ordinary programs
(`core/runtime_guard.go_first`): without that a look took five times as long, and in 5 of 210
rounds the simulator was not found (0 of 210 with it). And whether a file was changed right after
it was seen open is read from the times of the file, not only from when the guard came to look.

What can prevent this source from identifying the writer:

- An encryptor that gives itself a higher priority than the guard, on a computer it keeps busy.
- An encryptor that is never seen with an open file: one that has each file open for a
  very short time, or that writes through memory mapping and closes the file first.
- On Windows, a file that is open for less time than the answer takes (1 to 10 ms on
  GitHub's machines) has no name, and one that was seen after its last write shows
  nothing. The macOS source (3.5) has no such delay.
- On Windows and with `lsof`, only the folders in which files changed are looked at.
- FAT32 gives a renamed file another identity: there an encryptor that adds an ending is
  known only by files that were seen between the last write and the renaming.
- A program that writes encrypted-looking files of its own while an unseen encryptor
  works beside it can be taken for the writer of both.
- On Windows a program that saves by replacing the old file can still fail when a look is
  at that very file, while encrypted-looking files wait for their writer.

### 3.3 Windows: ETW (built) and a minifilter (designed, not built)

Two ways to learn the writer's PID before the next poll:

- **ETW, `Microsoft-Windows-Kernel-File` provider** (GUID
  `EDD08927-9CC4-4E65-B970-C2560FB5C289`), built in `core/runtime_etw.py`.
  Keywords `FILENAME` (0x10), `FILEIO` (0x20), `CREATE` (0x80), `WRITE`
  (0x200) and `CREATE_NEW_FILE` (0x1000); events `Create` (12) and
  `CreateNewFile` (30) give a FileObject its name, `Write` (16), or `SetInformation`
  (17) / `Rename` (19) with an information class that changes the length or
  name, marks it written by the event's process, and `Cleanup` (13) or
  `SETTLE_SECONDS` (0.5 s, a constant) of quiet finishes the write. A cached
  write can take the fast I/O path, which logs no `Write` event; so a file also
  counts for a process when its modified time falls between that process's
  `Create` and `Cleanup` (event times are system time; `MTIME_SLACK`, 0.05 s,
  covers the coarse file clock). A process that only reads a file changed
  before it opened it is not named. Writes by System (pid 4: the lazy writer) and by
  this tool are ignored. Kernel names (`\Device\HarddiskVolumeN\...`) are
  mapped to drive letters with `QueryDosDevice`, and a protected folder given in
  8.3 form or through a junction is matched by its real path. A
  real-time session (`StartTrace` / `EnableTraceEx2` / `OpenTrace` /
  `ProcessTrace`) delivers `Write` and `Close` events with the process ID and a
  `FileObject` key that maps to a name from `Create` events. It needs
  administrator rights (or the Performance Log Users group), adds no driver and
  can be written with `ctypes` against `advapi32` and `tdh`. Events arrive with a
  delay of up to a second unless the session's flush timer is lowered (this
  tool sets it to 100 ms with `EVENT_TRACE_USE_MS_FLUSH_TIMER`), and a
  busy system can drop events (the session reports `EventsLost`). It observes;
  it cannot block.
- **A file-system minifilter driver** (`FltRegisterFilter`, a pre-operation
  callback on `IRP_MJ_WRITE` and `IRP_MJ_SET_INFORMATION`) sees each write
  before it happens and can deny it. It must be written in C, signed through
  Microsoft's attestation or WHQL process with an EV certificate, and installed
  with an altitude in the anti-virus range. It is the only way on Windows to
  stop the first file, and it is out of scope for a Python project.

ETW is used automatically as administrator (`RUNTIME_GUARD_SOURCE=auto`) or
forced with `RUNTIME_GUARD_SOURCE=etw`. It still observes after the fact, so
the files written before the trip are lost until recovery brings them back.
Until a minifilter exists, also turn on **Controlled Folder Access**
(`controlled_folder_access` in `RUNTIME_GUARD_RESPONSE` or `CANARY_RESPONSE`),
which blocks unknown programs from writing to protected folders.

### 3.3.1 Windows: shadow-copy deletion (built)

Ransomware usually deletes the Volume Shadow Copy Service (VSS) snapshots
before it encrypts, so they cannot bring the files back. The ETW session also
enables `Microsoft-Windows-Kernel-Process` (keyword 0x10, event 1
`ProcessStart`). For each new process the guard reads its command line at once
(`NtQueryInformationProcess`, class 60) and matches it against the PE layer's
recovery-inhibition patterns (T1490): `vssadmin delete shadows`,
`wmic shadowcopy delete`, `Win32_ShadowCopy ... .Delete()`, `wbadmin delete
catalog -quiet`, `bcdedit ... recoveryenabled no` and the others. One match
trips that process at once (reason "ran a command that deletes shadow copies
or backups (T1490)") and it is suspended like any other trip. It is the
command's own process that is stopped (often `vssadmin.exe` or the `cmd.exe`
that started it); the program that launched it is named in the alert by the
process tree, and is caught by the write tracker when it starts encrypting.

Limits: a process that ends before its command line is read is reported in
the log only. Administrators who run these commands on purpose should stop the
guard first or use `RUNTIME_GUARD_EXCLUDE`.

### 3.3.2 Windows: shadow-copy deletion with no command line (built)

`core/vss_guard.py` covers the two ways to delete shadow copies from inside a
process, with no tell-tale command line:

- **WMI.** The ETW session also enables `Microsoft-Windows-WMI-Activity`
  (all keywords). Event 11 is logged as each WMI operation starts, with the
  operation text and the client's process id. A *local* operation that deletes
  a `Win32_ShadowCopy` (DeleteInstance, or ExecMethod `::Delete`) or writes or
  calls a method on `Win32_ShadowStorage` (shrinking it makes Windows purge
  copies) trips that client at once (reason "deleted shadow copies through WMI
  (T1490)"). Reading shadow copies or creating one does not trip. An operation
  that comes from another machine is logged as critical; its process is not
  on this machine and is not stopped.
- **VSS API** (`vssapi.dll`, `IVssBackupComponents::DeleteSnapshots`). The
  Kernel-Process provider's image-load events (keyword 0x40, event 5) name each
  process that loads `vssapi.dll`. Once a second the guard counts the shadow
  copy devices (`\Device\HarddiskVolumeShadowCopyN`, read with
  `NtQueryDirectoryObject`). When the count drops, every process that loaded
  `vssapi.dll` in the last 5 minutes, is still running and is not on the allow
  list trips (reason "deleted shadow copies through the VSS API (T1490)").

New defaults, for the owner's review: `API_WINDOW_SECONDS` 300 (how long a
`vssapi.dll` load counts), `COUNT_INTERVAL_SECONDS` 1, and the built-in allow
list (`vssvc.exe`, `wbengine.exe`, `svchost.exe`, `sdclt.exe`, `srtasks.exe`,
`rstrui.exe`, `systempropertiesprotection.exe`, `vds.exe`, `wmiprvse.exe`,
`services.exe`, `lsass.exe`, `msmpeng.exe`, `trustedinstaller.exe`,
`tiworker.exe`, `mrt.exe`). `VSS_API_ALLOW` adds names (third-party backup
agents that prune their own snapshots).

Limits:

- Both are observations. The deletion that triggered the trip has already
  started (WMI) or finished (API); the guard stops the process before it can
  delete more or start encrypting.
- The API signal is by time, not proof: a process that loaded `vssapi.dll`
  for another reason in the last 5 minutes and is still running is stopped if
  copies disappear for any other reason at that moment, unless it is on the
  allow list. Windows' own purge of old copies trips nothing when no such
  process is running.
- A process that loads `vssapi.dll`, deletes and exits within the same second
  is not running any more when the count drops: it is logged, not stopped.
- Deletion by a kernel driver, or through the volume snapshot driver's IOCTLs
  directly, is not seen.

Tested on GitHub's Windows runner (administrator, `AEGIS_VSS_TEST=1`): a
PowerShell child running `Remove-CimInstance` on a shadow copy the test made
is stopped with the WMI reason; a Python child calling `DeleteSnapshots` on
the test's own shadow copy through `vssapi.dll` is stopped with the API
reason; reading shadow copies (`Get-CimInstance`, `vssadmin list shadows`) and
making one trip nothing.

### 3.4 macOS: Endpoint Security (built, needs Apple's entitlement to run)

The supported way to see file writes with the writer's identity on macOS is the
**Endpoint Security** framework. `deploy/macos-es` holds a small C helper that
subscribes to `NOTIFY_CLOSE` (modified files), `NOTIFY_RENAME` and
`NOTIFY_EXEC` (only `tmutil` and `diskutil`, for snapshot deletion), packaged as
a system extension with a host app that activates it. `core/runtime_es.py`
(`EsSource`) reads its JSON lines from the extension's root-only socket, or
starts it as a child when `RUNTIME_ES_HELPER` names it. `auto` tries it first on
macOS and falls back to 3.5 when it is not installed or not entitled.

What stands between this and real Macs is Apple, not code: the
`com.apple.developer.endpoint-security.client` entitlement (granted on request
to a Developer ID team), Developer ID signing with provisioning profiles,
notarization, user approval and Full Disk Access. The steps, what CI tests and
what it cannot test: docs/MACOS_ENDPOINT_SECURITY.md. Blocking with
`AUTH_OPEN` stays designed only.

### 3.5 macOS without the entitlement: FSEvents plus libproc sampling (built)

`core/runtime_macos.FsEventsSource` (`RUNTIME_GUARD_SOURCE=fsevents`, and what
`auto` picks on macOS) is the unsigned fallback. FSEvents still says *what*
changed. *Who* changed it comes from the kernel through libproc, in-process,
instead of starting `lsof` (half a second to several seconds per call on a busy
Mac, so a writer that opens, writes and closes a file in milliseconds was mostly
gone before it was asked):

1. **Write counters.** Every 1 s, one `proc_pid_rusage` call per process reads
   its logical write counter (`ri_logical_writes`, `RUSAGE_INFO_V4`). Cheap; it
   only keeps a baseline.
2. **Hot sampling.** For 3 s after FSEvents reports a change under a protected
   folder, the pass repeats every 50 ms, and every 10 ms while several encrypted-looking
   files wait for their writer. The pauses vary, because a steady beat could always fall
   between two files of an encryptor. Only processes whose counter grew are
   looked at closely: their open files and folder handles
   (`PROC_PIDLISTFDS`, `PROC_PIDFDVNODEPATHINFO`, with the open-for-writing flag)
   and their working folder (`PROC_PIDVNODEPATHINFO`). A slow pass stretches the
   interval so sampling stays under a quarter of one core.
3. **Attribution.** A changed file is shown to be the work of the process that had it
   open for writing in the last 2 s and has let go of it. Failing that, it goes to the
   only process that was writing and had a file in that folder in the last 5 s, if it
   also works there (a folder handle, or its working folder) and has written at least as
   much as was changed. An editor with an open document is neither. Then the shared rules
   of 3.2 apply: protected processes left out, two proofs at least.

Tested on the macOS CI runners (`tests/test_runtime_macos.py`): the libproc
structure sizes against the running kernel, the simulator holding each file
40 ms, the simulator writing each file in one go while walking the folder
(`--walk`, the folder stays open as in real encryptors), and 150 ordinary text
files written, renamed and appended to by another process, which must not trip.

Limits, plainly:

- **Observe only.** Like fanotify notification mode and ETW, it acts after the
  writes; files encrypted before the trip come back through file recovery.
- **Sampling can miss.** A writer is named only if samples catch it with two of the
  files open, or working in the folder, while its counter grows. An encryptor that lists
  the folder first, closes it, then opens, writes and closes each file in under a
  millisecond from a working folder elsewhere can slip between samples. The Endpoint
  Security client (3.4) has no such gap.
- **The folder rule is a guess by place.** A program that has a protected folder open and
  writes much, wherever, while an unseen encryptor works in that folder, is taken for the
  writer.
- **Rights.** Without root, libproc shows only the user's own processes; as a
  LaunchDaemon (root) it sees all. Encryptors usually run as the user, so the
  per-user mode still covers the common case.
- **FSEvents latency.** Events can arrive tens of milliseconds late and are
  coalesced; only the folder-level fact matters here.

### 3.6 Fileless and in-memory checks (built)

`core/fileless.py` adds a second kind of signal to the same tracker: what a
process *is*, not only what it writes. It runs whenever the guard runs
(`RUNTIME_FILELESS=1`, the default) and has three parts.

- **Command lines.** Each new process's command line is classified once:
  PowerShell with `-EncodedCommand` (decoded, then checked again), PowerShell
  that loads an assembly from base64 or calls `VirtualAlloc` and
  `CreateThread`, download-and-run (`iex` with `DownloadString` and the like),
  and LOLBins (`rundll32 javascript:`, `regsvr32 /i:URL scrobj`, `mshta`,
  `certutil -urlcache/-decode`, `bitsadmin /transfer`, `wmic process call
  create`, remote `cscript`/`wscript`, `base64 -d | sh`, `curl | sh`,
  interpreters running base64 through `exec`/`eval`). On Windows the ETW
  process-start events (3.3.1) feed the same classifier, so a short-lived
  process is seen too.
- **Executable memory without a file.** On Linux `/proc/PID/maps`, on Windows
  `VirtualQueryEx`: executable regions with no file behind them and
  write+execute (RWX) regions. A program running from a `memfd` (Linux) is
  reported on its own.
- **YARA on process memory.** The rules in `rules/memory/*.yar` (a separate
  folder; the file scanner reads only `rules/*.yar`, so nothing changes for
  files) are run against the process's memory with yara-python
  (`rules.match(pid=...)`). They are: a harmless test marker the simulator
  holds, a reflective-loader pattern and ransom-note text in memory.

Severities (new, documented defaults for this layer only):

| Severity | What | Effect |
|---|---|---|
| high | memfd program; PowerShell assembly load from base64 or VirtualAlloc+CreateThread; `rundll32 javascript:`; `regsvr32` scriptlet from a URL; the test marker rule | trips at once, like a shadow-deletion command |
| medium | encoded PowerShell, download-and-run, the other LOLBins, the other memory rules | marks the process for `SUSPECT_SECONDS` (300 s); it then trips at `RUNTIME_GUARD_NOTE_FILES` (3) encrypted-looking files instead of 10 |
| low | executable memory without a file, RWX regions | logged only (JIT engines such as Node and Java have them) |

Memory regions and YARA are checked for a process when its command line was
flagged, and when it writes its first encrypted-looking file (the guard asks for
a deep look then). Every process is not scanned all the time, which keeps the
cost low.

When memory scanning is enabled, a missing rule set or a compilation
failure produces a startup warning. A failed process read logs its
category and running count at most once per minute per category. It
does not produce a detection or trigger containment. A skipped read
leaves that process's memory unassessed. The ordinary-process check
reports `memory_scans_completed` and `memory_scan_failures` alongside
the findings so the operator can see how many reads succeeded.

Coverage by OS:

| | Linux | Windows | macOS |
|---|---|---|---|
| Command lines | yes | yes (plus ETW process starts) | yes (`ps`) |
| Unbacked/RWX regions | yes | yes | no |
| memfd | yes | n/a | n/a |
| YARA on memory | yes (same user, or root) | yes (same user, or admin) | root only (`task_for_pid`), not tested in CI |

Tests: `tests/test_fileless.py` has unit tests for the classifier, the maps
parser, the tracker and the watcher, and real tests with
`tools/fileless_simulator.py` (it only sleeps, with the marker in RWX memory or
its program in a memfd) where the watcher sees only the simulator and the guard
may stop only it. `tools/fileless_fp_check.py` starts ordinary processes
(Python, Node, Java's jshell, shells, PowerShell, cmd, cscript, osascript where
present), inspects each one in full and fails if any gets a high or medium
finding; the CI host-protection job runs it on Linux, Windows and macOS and keeps
the JSON. Locally on Linux: 9 ordinary processes, 0 high or medium, 2 low only
(Node and jshell JIT memory).

Limits: a command line can be hidden or spoofed by a process that rewrites its
own; a payload that never touches the command line and is not in the memory
rules is only seen through its file writes, as before. Memory rules match known
text; they are not a sandbox.

## 4. Measured behaviour

**As root on Linux**, in a container (kernel 6.18, Python 3.12), 300 to 400 throwaway 9 KiB
text files, the harmless simulator (`tools/encryption_simulator.py`):

| Simulator speed | fanotify (root) |
|---|---|
| holds each file 40 ms, 10 ms pause | stopped after 10 files |
| 2 ms pause (about 500 files/s) | stopped after 10 to 12 of 400 |
| no pause (about 15,000 small files/s) | trip raised, but the simulator had already finished all 300 files (in about 20 ms) |

So: fanotify stops an encryptor running at hundreds of files per second within
the first dozen files. An encryptor that finishes the whole folder in tens of
milliseconds finishes before any notification-mode monitor can act; only a
blocking hook (fanotify permission events, a minifilter, Endpoint Security
`AUTH` events) prevents that, which is why file recovery (section 7) exists.

**Without special rights** (3.2, and 3.5 on macOS; measured on 2026-12-22, CR-49 to CR-51).
300 text files of 8 KB. Files that were encrypted when the encryptor was named: the median of
each group of five runs, and the most of any run.

| The simulator has each file open for | Windows Server 2025 | Ubuntu 26.04 | macOS 27 |
|---|---|---|---|
| 40 ms, then pauses 10 ms | 11 to 14 (15) | 9 to 11 (11) | 11 (11) |
| 10 ms, no pause | 33 to 37 (49) | 32 (35) | 13 to 14 (20) |
| 4 ms, then pauses 20 ms | 20 to 24 (30) | 29 to 42 (61) | 12 to 13 (22) |
| a moment (under 1 ms), then pauses 5 ms | **never named** | **never named** | in 23 of 25 runs, 103 to 227 (300) |
| a moment, then pauses 10 ms; the folder stays open (`--walk`) | **never named** | **never named** | 13 to 14 (15) |

It makes no difference whether the files get new names, or whether another program has two
documents open in the folder: the figures cover both. No other program was named in any of
the 295 runs. With every processor of the Windows machines busy it took no longer: 11 to 15, 24
to 27 and 13 to 15 files, the most of any run 70.

So an encryptor that has each file open for a few thousandths of a second is stopped after some
tens of files, and a faster one is not seen on Windows and Linux. Where that matters, run the
guard as administrator or root: ETW and fanotify name the writer of every file.

### 4.1 Benchmark: cost and detection time (`tools/guard_benchmark.py`)

`python tools/guard_benchmark.py [--source auto] [--runs 3] [--json out.json]`
measures, on throwaway files in a new temporary folder:

- **idle**: the guard's CPU (percent of one core) and memory (RSS) while it
  watches 300 documents and nothing writes;
- **load**: the same while a child process does ordinary office work (text,
  CSV, JSON, zipped documents, SQLite, gzipped logs) at 40 files per second
  for 10 seconds; the time the guard spends on each batch of events; and the
  number of false trips, which must be zero;
- **detect**: the harmless simulator encrypts the documents (`--sim-args`,
  default 40 ms per file); per run, the time from the first encrypted file's
  modification to the stop, and how many files were encrypted by then.

Baseline in a Linux container (4 CPUs, kernel 6.18, Python 3.12, root):

| | fanotify | Best-effort (watchdog) |
|---|---|---|
| Idle CPU / RSS | 0.2% of a core / 166 MB, no growth | 0.2% / 165 MB, no growth |
| Load: files saved, CPU | 193 files in 6 s, 1.5% | 191 files, 4.0% |
| Load: time per batch p50 / p95 | 0.018 / 0.027 ms | 0.027 / 0.048 ms |
| Load: false trips | 0 | 0 |
| Detect: stopped | 2 of 2 | 2 of 2 |
| Detect: first encrypted file to stop (median) | 0.47 s | 0.45 s |
| Detect: files encrypted before the stop (median) | 10.5 of 300 | 10 of 300 |

The RSS is the whole process (Python, the engine and its libraries); the
guard's own share is the growth, which stayed under 1 MB. With `--sim-args ""`
(no pause) fanotify raised the trip in 15 ms but the simulator had already
finished all 300 files, as section 4 says.

CI runs the benchmark on each operating system with Python 3.12 as a
**non-blocking** step (Linux as root with fanotify, Windows as administrator
with ETW, macOS with the best-effort source). It writes the numbers to the
job summary and uploads the JSON as the artifact `guard-benchmark-<os>`. Hosted
runners are noisy, so compare a run with earlier runs on the same runner type,
not with this table. Turn the step into a gate (a time or CPU limit) only once
a few weeks of runs show how much it varies.
### 4.2 Replaying traces (every platform, no privileges)

`core/runtime_replay.py` replays a trace, the list of events a source would
report, through the real tracker, the real content check
(`encrypted_looking`) and, for ETW traces, the real `FileWrites`
bookkeeping. The stopper only records what it would have done. The format is
in the module's docstring; `tools/make_replay_traces.py` writes the bundled
traces in `tests/data/replay/`, and `tests/test_runtime_replay.py` replays all
of them in the normal test run, so every CI job (Linux, Windows, macOS)
checks them. By hand:

```
python tools/replay_events.py tests/data/replay
python tools/replay_events.py tests/data/replay --set runtime_guard_window_seconds=30
```

The traces are synthetic: each written file is described by what it starts
with (`random`, `text`, `png`, `zip`, `kdbx`, `openpgp`, `mp4`, ...) and the
replay builds a 64 KiB head from that. Results with the default settings
(window 10 s, 10 files, or a ransom note plus 3):

| Trace | Expected | Tripped at | Files lost |
|---|---|---|---|
| encryptor-fast-rename (20 files/s) | trip | 0.45 s | 10 |
| encryptor-in-place (4 files/s) | trip | 2.25 s | 10 |
| encryptor-note-first (note, then 1 file per 2 s) | trip | 5 s | 3 |
| encryptor-next-to-a-backup (only the encryptor trips) | trip | 0.92 s | 10 |
| encryptor-fan-out (8 processes, 6 files each) | alert, nothing is stopped | 0.43 s | 20 |
| encryptor-one-process-per-file (10 files/s) | alert, nothing is stopped | 1.9 s | 20 |
| shadow-copy-delete (vssadmin) | trip | at once | 0 |
| etw-encryptor-fast | trip | 0.5 s | 10 |
| etw-shadow-copy-delete (wmic) | trip | at once | 0 |
| benign-backup-zips, benign-photo-import, benign-video-copy, benign-keepass-saves, benign-user-encryption (gpg, age, openssl), benign-archive-tools, benign-office-autosave, benign-several-programs, etw-benign-backup | no trip | | |

Three traces record known gaps. They pass because they assert today's wrong
result, so a fix shows up as a changed test, not a silent one (the video-copy
false positive was such a gap until 2026-12-15; section 4.3):

| Trace | Today | Why |
|---|---|---|
| gap-forged-media-header | missed | random bodies behind a copied MP4 header count as video, as they do behind a PNG or ZIP header (header checks can be forged; the file layer's at-rest checks still see these files under a document extension) |
| gap-slow-encryptor | missed | 1 file every 1.5 s never reaches 10 files in the 10 s window |
| gap-header-kept | missed | intermittent encryption that keeps a known header; the file layer's partial-encryption check finds these at rest |

### 4.3 Media containers (2026-12-15)

A copy of short videos tripped the guard: MP4 and WebM were not known formats, so
their compressed bodies counted as encrypted. `detect_format()` now knows
media containers, each by its structure, not a bare magic number:

| Format | Files | Test |
|---|---|---|
| `isobmff` | MP4, MOV, M4A, 3GP, HEIF/AVIF | a first box of known type (`ftyp`, `moov`, `mdat`, `free`, `skip`, `wide`, `pnot`) and sane size; `ftyp` 16 B to 4 KiB with a printable brand |
| `matroska` | WebM, MKV | EBML magic and a DocType of `webm` or `matroska` in the header |
| `ogg` | Ogg Vorbis/Opus/Theora | `OggS`, version 0, beginning-of-stream page |
| `flac` | FLAC | `fLaC`, then a 34-byte STREAMINFO block |
| `id3` | MP3 with an ID3v2 tag | `ID3`, version 2 to 4, syncsafe size |
| `riff-media` | WAV, AVI | `RIFF` with `WAVE` or `AVI ` |

No weight, threshold, window or YARA rule changed; the guard counts what it
counted before, and these heads are no longer "unknown". Before and after on the
same inputs (random seed fixed):

| Measure | Before | After |
|---|---|---|
| Media files the guard counts as encrypted (217: 163 made with ffmpeg in 13 containers and 12 codecs, 3 of them empty failed VP9 encodes; 54 found on the test machine) | 28 (25 MP4, 1 MOV, 1 M4A, 1 WebM) | 0 |
| benign-video-copy trace (was gap-video-copy) | trips after 0.9 s | no trip |
| Random 64 KiB heads the guard counts (20,000) | 19,989 | 19,989 |
| Random 256-byte heads given any known format (1,000,000) | 14 | 14 |
| File layer: encrypted copies under a validated extension flagged (1,321) | 1,321 | 1,321 |
| File layer: benign corpus (3,217 files) flagged encrypted / mismatched | 0 / 3 | 0 / 3 |
| Encryptor traces that trip (7) | 7 | 7 |

Known limit, recorded as `gap-forged-media-header`: an encryptor that writes a
valid MP4 header in front of its output is not counted, the same limit as for a
PNG or ZIP header. The file layer does not validate media extensions, so an
encrypted `.mp4` at rest is still only seen by the other layers; adding them to
`EXPECTED_FORMATS` would be a separate detection change.

## 5. Safety of the tests

- The simulator refuses any folder that is not under the system temporary folder
  and does not contain the marker file `.aegis-simulator-ok`. It overwrites only
  the files it finds there with random bytes; it has no key, no network, no
  persistence and no spreading.
- Every test that starts the guard builds it with
  `may_stop=lambda pid: pid == simulator.pid`, so no other process can be
  stopped, and kills the simulator at the end.
- The fanotify tests run as root only in CI (a separate step with `sudo`) and in
  a container; on a desktop they skip unless the suite runs as root.

## 6. Settings

| Setting | Default | Meaning |
|---|---|---|
| `RUNTIME_GUARD` | off | Run the guard in background mode |
| `RUNTIME_GUARD_DIRS` | `WATCH_DIRS` | Folders to protect (`;`, also `:` outside Windows) |
| `RUNTIME_GUARD_SOURCE` | `auto` | `fanotify`, `etw`, `endpointsecurity`, `fsevents`, `watchdog` or `auto` (fanotify or ETW if it works; on macOS Endpoint Security if installed and entitled, else `fsevents`) |
| `RUNTIME_ES_HELPER` | empty | macOS: the Endpoint Security helper to start as a child when the system extension's socket is absent |
| `RUNTIME_GUARD_WINDOW_SECONDS` | 10 | Sliding window per process |
| `RUNTIME_GUARD_ENCRYPTED_FILES` | 10 | Encrypted-looking files that trip |
| `RUNTIME_GUARD_NOTE_FILES` | 3 | ... when the same process also wrote a ransom note |
| `RUNTIME_GUARD_MODE` | `suspend` | or `terminate` |
| `RUNTIME_GUARD_EXCLUDE` | empty | Extra process names never to stop |
| `RUNTIME_GUARD_RESPONSE` | empty | Canary actions to run after a trip |
| `VSS_API_ALLOW` | empty | Windows: extra program names allowed to delete shadow copies through `vssapi.dll` |
| `RUNTIME_FILELESS` | on | Fileless and in-memory checks (3.6) while the guard runs |
| `RUNTIME_FILELESS_YARA` | on | YARA on process memory (needs yara-python) |
| `RUNTIME_FILELESS_INTERVAL` | 1 s | How often new processes are looked at (0.1 to 60) |

## 7. File recovery

`RECOVERY_STORE=1` (with `RUNTIME_GUARD=1`) keeps a copy of the protected files
so the files encrypted before the stop can be restored (`core/recovery.py`).

- **Baseline.** When the guard starts, it copies the files in the protected
  folders, newest first, until `RECOVERY_MAX_MB` is used. Files that already look
  encrypted and files over `RECOVERY_MAX_FILE_MB` are skipped. A restart copies
  only what changed since the last copy.
- **While running.** Every finished write that does not look encrypted is copied
  again in a background thread, once the file has been quiet for a second (after 30 s at
  the latest). The queue is bounded: under a flood, copies are dropped and counted, the
  guard never waits. Encrypted-looking writes are never stored, nor are empty files.
- **Half-encrypted files.** A file the encryptor was still writing can pass the
  randomness test (part random, part the old text). When the guard stops a
  process, every copy that process wrote is dropped, so the copy that is
  restored is the one from before it touched the file. The best-effort source
  cannot always name the writer of a change, so a new copy is also refused,
  whoever wrote it, when a 1 KiB block at its start is random where the newest
  copy's was not. The tests use a simulator that writes each file in four pieces
  to check exactly this.
- **Storage.** Content-addressed (SHA-256), zlib-compressed copies in a private
  folder (0700; files 0600) with a SQLite index. Identical content is stored once.
  At most `RECOVERY_VERSIONS` copies per file; over the budget the oldest copies
  go first and a file's only copy goes last. Every copy is checked against its
  SHA-256 when it is read back.
- **Restore.** `--recover-list` shows the files that are now missing or
  encrypted-looking and have a copy, plus `partial` files: changed since their
  good copy so that a 1 KiB block at their start is now random where the copy's
  was not (intermittent encryption, or an encryptor stopped mid-file). Only
  unknown-format files count, so a document saved as a ZIP-based format is not
  listed. The same size and modification time as the copy do not hide such a
  file: an encryptor can put the old time back; `--recover DEST` writes those copies into the
  new, empty folder `DEST`, mirroring the original paths. Nothing is overwritten;
  you check the files and move them back. `--recover-under DIR` limits both to
  one folder.

Measured with the simulator: with fanotify, the 10 files encrypted before the stop
(of 200) came back byte for byte; with the best-effort source, the same for the
10 to 14 files it lost.

Limits:

- **Not a backup.** The copies are on the same disk. Ransomware running as the
  same user can delete or encrypt the store too, unless the guard runs as another
  user: in fanotify mode it runs as root, so the store is root-owned and out of a
  user-level encryptor's reach. On a single-user desktop, keep real backups.
- `RECOVERY_DIR` must be outside the protected folders (the configuration check
  refuses it inside).
- A file created and encrypted before the guard ever saw a good version of it
  (for example, during a burst that filled the queue) has no copy. A version saved less
  than about a second before the encryption is not in the store; the one before it is.
- Files larger than `RECOVERY_MAX_FILE_MB` (32 MB) are not kept.

| Setting | Default | Meaning |
|---|---|---|
| `RECOVERY_STORE` | off | Keep copies (needs `RUNTIME_GUARD`) |
| `RECOVERY_DIR` | app data folder `/recovery` | Where copies are kept; outside the protected folders |
| `RECOVERY_MAX_MB` | 1024 | Total budget |
| `RECOVERY_MAX_FILE_MB` | 32 | Larger files are not kept |
| `RECOVERY_VERSIONS` | 3 | Copies per file |

### 7.1 Windows shadow copies (built)

`--recover-shadows DEST --recover-under DIR` (Windows) lists the shadow copies
(`Win32_ShadowCopy`), walks each one's copy of DIR newest first, and copies
into the new folder DEST every file that is missing, encrypted-looking or
partly encrypted now but good in the snapshot. An older snapshot fills in a
file the newer one already holds encrypted. It only reads: it never creates or
deletes a snapshot and never writes over a file. Files over 256 MiB are listed,
not copied. Shadow copies exist only if Windows or backup software made them
(System Restore, `Win32_ShadowCopy.Create`, a backup tool).
