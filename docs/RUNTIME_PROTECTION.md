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
| Windows | ETW kernel-file provider, or a minifilter driver | **Designed only** (below) |
| macOS | FSEvents + `lsof` lookup | Built and tested, best effort |
| macOS | Endpoint Security | **Designed only**; needs an Apple entitlement (below) |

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
antivirus processes running from their system folders) are left out of the lookup, so an antivirus scanning the
same new files does not hide the writer. It needs no special rights and is the
fallback everywhere.

### 3.3 Windows: ETW or a minifilter (designed, not built)

Two ways to learn the writer's PID before the next poll:

- **ETW, `Microsoft-Windows-Kernel-File` provider** (GUID
  `EDD08927-9CC4-4E65-B970-C2560FB5C289`), keywords `KERNEL_FILE_KEYWORD_WRITE`
  (0x20), `..._RENAME_SETLINK_PATH` (0x400) and `..._FILENAME` (0x10). A
  real-time session (`StartTrace` / `EnableTraceEx2` / `OpenTrace` /
  `ProcessTrace`) delivers `Write` and `Close` events with the process ID and a
  `FileObject` key that maps to a name from `Create` events. It needs
  administrator rights (or the Performance Log Users group), adds no driver and
  can be written with `ctypes` against `advapi32` and `tdh`. Events arrive with a
  delay of up to a second unless the session's flush timer is lowered, and a
  busy system can drop events (the session reports `EventsLost`). It observes;
  it cannot block.
- **A file-system minifilter driver** (`FltRegisterFilter`, a pre-operation
  callback on `IRP_MJ_WRITE` and `IRP_MJ_SET_INFORMATION`) sees each write
  before it happens and can deny it. It must be written in C, signed through
  Microsoft's attestation or WHQL process with an EV certificate, and installed
  with an altitude in the anti-virus range. It is the only way on Windows to
  stop the first file, and it is out of scope for a Python project.

Planned order: ETW first (no driver, same tracker), behind
`RUNTIME_GUARD_SOURCE=etw`, with tests on the Windows CI runner (which runs as
administrator). Until then, turn on **Controlled Folder Access**
(`controlled_folder_access` in `RUNTIME_GUARD_RESPONSE` or `CANARY_RESPONSE`),
which blocks unknown programs from writing to protected folders.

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
`AUTH` events) prevents that, which is why file recovery is the next part.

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
| `RUNTIME_GUARD_SOURCE` | `auto` | `fanotify`, `watchdog` or `auto` (fanotify if it works) |
| `RUNTIME_GUARD_WINDOW_SECONDS` | 10 | Sliding window per process |
| `RUNTIME_GUARD_ENCRYPTED_FILES` | 10 | Encrypted-looking files that trip |
| `RUNTIME_GUARD_NOTE_FILES` | 3 | ... when the same process also wrote a ransom note |
| `RUNTIME_GUARD_MODE` | `suspend` | or `terminate` |
| `RUNTIME_GUARD_EXCLUDE` | empty | Extra process names never to stop |
| `RUNTIME_GUARD_RESPONSE` | empty | Canary actions to run after a trip |
