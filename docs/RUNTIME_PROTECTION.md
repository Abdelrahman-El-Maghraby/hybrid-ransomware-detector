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
| Windows | file events + Restart Manager lookup | Built and tested, best effort |
| Windows, administrator | ETW kernel-file provider (kernel names the writer) | **Built and tested** (CI runs it on the Windows runner, as administrator) |
| Windows | minifilter driver (blocks before the write) | **Designed only** (below) |
| macOS | FSEvents + `lsof` lookup | Built and tested, best effort |
| macOS | Endpoint Security | **Designed only**; needs an Apple entitlement (below) |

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
   the PID-reuse check runs just before the signal.
3. The suspension is recorded in the containment state file, so
   `--resume-pid PID` (or `all`) undoes it after a false alarm, as for the canaries.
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

### 3.2 Every platform: file events plus open-files lookup (built, best effort)

`WatchdogSource` takes file-system events from `watchdog` (inotify, FSEvents,
ReadDirectoryChangesW), which do **not** say who wrote. Every 0.2 s it asks the
operating system which processes hold files open for writing in the folders
that changed, with the lookup the canary containment already has
(`core/containment.find_holders`: `/proc` on Linux, `lsof` on macOS, the
Restart Manager on Windows), and gives each changed file to:

1. the process that has that file open, else
2. the only process writing in that folder, else
3. the process seen writing in that folder in the last 2 s.

A process that opens, writes and closes each file between two polls, with no
other file open, is **not seen**. On Windows the Restart Manager cannot tell
reads from writes, and it names the processes holding files but not which
files, so there the lookup is made once per changed folder (at most 16 per
poll). Processes the guard would never stop (critical, system, indexing and
antivirus processes) are left out of the lookup, so an antivirus scanning the
same new files does not hide the writer. It needs no special rights and is the
fallback everywhere.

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

Limits: a deletion done through the VSS COM API directly, with no such command
line, is not seen; a process that ends before its command line is read is
reported in the log only. Administrators who run these commands on purpose
should stop the guard first or use `RUNTIME_GUARD_EXCLUDE`.

### 3.4 macOS: Endpoint Security (designed, not built)

The supported way to see file writes with the writer's identity on macOS is the
**Endpoint Security** framework (`es_new_client`, `es_subscribe` to
`ES_EVENT_TYPE_NOTIFY_CLOSE` with `modified == true`, `NOTIFY_RENAME`,
`NOTIFY_UNLINK`, and `ES_EVENT_TYPE_AUTH_OPEN` to block). Each message carries
an audit token (PID, code-signing identity).

Plainly: **this cannot ship from this project as it stands.**

- The client must be signed with the
  `com.apple.developer.endpoint-security.client` entitlement, which Apple grants
  on request to a registered Developer ID team; without it `es_new_client`
  returns `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED`.
- It must run as root, and the user must grant the app Full Disk Access
  (`ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED` otherwise).
- It is a C API with blocks; a Python process would need a small signed helper
  (Swift or C) that forwards events, packaged and notarized as a system
  extension or a launch daemon.
- `AUTH_OPEN` must answer within a deadline or the system kills the client, so
  blocking mode needs the same care as fanotify permission events.

Until the project has an Apple Developer account and a signed helper, macOS uses
the best-effort source (FSEvents plus `lsof`).

## 4. Measured behaviour

In a Linux container (kernel 6.18, Python 3.12), 300 to 400 throwaway 9 KiB text
files, the harmless simulator (`tools/encryption_simulator.py`):

| Simulator speed | fanotify (root) | Best-effort source |
|---|---|---|
| holds each file 40 ms, 10 ms pause | stopped after 10 files | stopped after 10 to 14 files |
| 2 ms pause (about 500 files/s) | stopped after 10 to 12 of 400 | **missed** (no file open at poll time) |
| no pause (about 15,000 small files/s) | trip raised, but the simulator had already finished all 300 files (in about 20 ms) | **missed** |

So: fanotify stops an encryptor running at hundreds of files per second within
the first dozen files. An encryptor that finishes the whole folder in tens of
milliseconds finishes before any notification-mode monitor can act; only a
blocking hook (fanotify permission events, a minifilter, Endpoint Security
`AUTH` events) prevents that, which is why file recovery (section 7) exists.

### 4.1 Replaying traces (every platform, no privileges)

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
| shadow-copy-delete (vssadmin) | trip | at once | 0 |
| etw-encryptor-fast | trip | 0.5 s | 10 |
| etw-shadow-copy-delete (wmic) | trip | at once | 0 |
| benign-backup-zips, benign-photo-import, benign-video-copy, benign-keepass-saves, benign-user-encryption (gpg, age, openssl), benign-archive-tools, benign-office-autosave, etw-benign-backup | no trip | | |

Four traces record known gaps. They pass because they assert today's wrong
result, so a fix shows up as a changed test, not a silent one (the video-copy
false positive was such a gap until 2026-12-15; section 4.2):

| Trace | Today | Why |
|---|---|---|
| gap-forged-media-header | missed | random bodies behind a copied MP4 header count as video, as they do behind a PNG or ZIP header (header checks can be forged; the file layer's at-rest checks still see these files under a document extension) |
| gap-slow-encryptor | missed | 1 file every 1.5 s never reaches 10 files in the 10 s window |
| gap-fan-out | missed | counts are per process; 8 workers with 6 files each stay under 10 |
| gap-header-kept | missed | intermittent encryption that keeps a known header; the file layer's partial-encryption check finds these at rest |

### 4.2 Media containers (2026-12-15)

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
| `RUNTIME_GUARD_SOURCE` | `auto` | `fanotify`, `etw`, `watchdog` or `auto` (fanotify or ETW if it works) |
| `RUNTIME_GUARD_WINDOW_SECONDS` | 10 | Sliding window per process |
| `RUNTIME_GUARD_ENCRYPTED_FILES` | 10 | Encrypted-looking files that trip |
| `RUNTIME_GUARD_NOTE_FILES` | 3 | ... when the same process also wrote a ransom note |
| `RUNTIME_GUARD_MODE` | `suspend` | or `terminate` |
| `RUNTIME_GUARD_EXCLUDE` | empty | Extra process names never to stop |
| `RUNTIME_GUARD_RESPONSE` | empty | Canary actions to run after a trip |

## 7. File recovery

`RECOVERY_STORE=1` (with `RUNTIME_GUARD=1`) keeps a copy of the protected files
so the files encrypted before the stop can be restored (`core/recovery.py`).

- **Baseline.** When the guard starts, it copies the files in the protected
  folders, newest first, until `RECOVERY_MAX_MB` is used. Files that already look
  encrypted and files over `RECOVERY_MAX_FILE_MB` are skipped. A restart copies
  only what changed since the last copy.
- **While running.** Every finished write that does not look encrypted is copied
  again in a background thread (a bounded queue: under a flood, copies are
  dropped and counted, the guard never waits). Encrypted-looking writes are
  never stored.
- **Half-encrypted files.** A file the encryptor was still writing can pass the
  randomness test (part random, part the old text). When the guard stops a
  process, every copy that process wrote is dropped, so the copy that is
  restored is the one from before it touched the file. The tests use a simulator
  that writes each file in four pieces to check exactly this.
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
  listed; `--recover DEST` writes those copies into the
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
  (for example, during a burst that filled the queue) has no copy.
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
