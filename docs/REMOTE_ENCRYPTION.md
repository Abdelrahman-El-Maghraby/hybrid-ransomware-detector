# Remote encryption over a network share

Ransomware often encrypts a file server's shares from another machine. On the
server, the local process that writes the files is the file server itself
(`smbd` on Linux, the kernel `System` process on Windows), so stopping "the
writer" would either stop the file server for everyone or, on Windows, not be
possible at all. Remote protection finds the client session behind those
writes instead, ends that session and blocks that client on the SMB ports.

Code: `core/remote_sessions.py`, wired into `core/runtime_guard.py`
(`make_stopper`, `remote_guard_from_config`). Tests:
`tests/test_remote_sessions.py` (logic, every platform),
`tests/test_remote_samba.py` (real Samba, Linux, root),
`tests/test_remote_smb_windows.py` (real SMB share, Windows, administrator).

## 1. How it works

### Linux (Samba)

1. The fanotify guard already names the process behind each finished write.
   For a share served by Samba that is the `smbd` child serving one client
   connection (one child per connection).
2. When that child trips the usual rule (encrypted-looking files at
   ransomware speed, or a ransom note), the stopper sees that the writer is an
   `smbd` whose parent is `smbd` and asks `smbstatus --json` which session that
   child serves: client address, user, session id.
3. Cut-off: the guard kills that `smbd` child only (the client's connection
   drops; every other client and the main `smbd` keep running), then inserts
   `iptables` (or `ip6tables`) rules dropping that client on the SMB ports,
   tagged with the comment `aegis-remote`.
4. The block is recorded in the containment state file
   (`remote_blocks`). `--unblock-remote` removes every recorded block.

The main `smbd` is never stopped. If `smbstatus` cannot name the session (no
Samba tools, a custom config path not set in `SAMBA_CONF`), the child is still
killed, which ends that one connection, but no block is added.

### Windows (SMB server)

1. ETW names the kernel `System` process (pid 4) for writes that arrive over
   SMB, so the ETW guard ignores them. A second guard,
   `SmbSessionSource`, watches the protected folders with file events and keeps
   a PowerShell loop (its own child process) printing `Get-SmbOpenFile` every
   `REMOTE_GUARD_POLL_SECONDS`.
2. A finished write that looks encrypted waits up to 10 seconds for its writer. It
   is shown to be a session's work when that session had the file open **for
   writing** (`Permissions` in the answer) in the last 3 seconds, under this name or
   the one it had before. A session that is shown with two such files is the writer
   of all that waits. A colleague who reads files there, or has one document open, is
   not cut off for the work of somebody else (CR-50): the writer may well be a
   program on the server itself. Each session gets its own history in the usual
   per-process tracker (a synthetic id, never a real pid).
3. Cut-off: `Close-SmbSession -SessionId N -Force`, then a Windows Firewall
   inbound block rule for the client address on the SMB ports, in the rule
   group "Aegis Sentinel remote block". Recorded and removed the same way.
   A loopback client gets no rule: Windows Firewall does not filter loopback,
   so ending its session is all that is done.

## 2. Settings (new; defaults for the owner's review)

| Setting | Default | Meaning |
|---|---|---|
| `REMOTE_GUARD` | on (when `RUNTIME_GUARD` is on) | look for a remote session behind a file-server writer |
| `REMOTE_GUARD_BLOCK` | on | add the firewall block after ending the session |
| `REMOTE_GUARD_PORTS` | `445,139` | ports the block covers |
| `REMOTE_GUARD_NEVER_BLOCK` | empty | comma-separated addresses never blocked (backup servers, admins) |
| `REMOTE_GUARD_POLL_SECONDS` | 0.5 | Windows: how often `Get-SmbOpenFile` is read |
| `SAMBA_CONF` | empty | Linux: smb.conf path for `smbstatus`, if not the default |
| `OPEN_MEMORY_SECONDS` (constant) | 3 | Windows: how long a seen open file attributes writes |

The trip thresholds are the runtime guard's existing ones; none changed.
Alerts: the webhook gets a new optional `remote` key (list of sessions);
email uses the new reason code `runtime_remote_session`. Both are additions;
existing receivers keep working.

## 3. What is tested, and how

| Part | Status |
|---|---|
| smbstatus / Get-SmbOpenFile parsing, attribution, cut-off commands, records, unblock, alert payload | unit tests, every platform |
| Linux: a real `smbd` (own config, free port, temp folder) and an `smbclient` uploading random bytes | built and tested: the guard ends that client's `smbd` child after 5 files, the main `smbd` keeps running, the client cannot reconnect, `--unblock-remote` code restores access (CI: Linux, Python 3.12) |
| Windows: a new temporary share written through `\\localhost` | built, tested in CI: the guard ends the session (the client is loopback there, so no rule, by design); a firewall rule for a documentation-range address (192.0.2.77) is added, checked and removed. Whether the rule stops real traffic from another machine is not proven in CI |
| Windows: a session with a document open while files beside it are encrypted on the server itself | built, tested in CI: the session is left alone, and a file it only reads is told apart from one it writes |

No real malware; the "encryptor" writes random bytes into a temporary folder.
The tests stop only their own `smbd` children / SMB session.

## 4. Limits

- **Windows attribution is by polling.** A client is cut off once two of its
  encrypted files were open at the moment of a poll. One that has each file open for
  a small part of the poll interval finishes some files first, or is never named.
- **The first files are lost.** Like the local guard, it reacts after the
  threshold; files written before that are already encrypted.
- **Addresses, not machines.** A client behind NAT or a VPN concentrator shares
  its address with others; blocking it blocks them too. Use
  `REMOTE_GUARD_NEVER_BLOCK` for such addresses.
- **Kerberos users are not disabled.** The account behind the session can
  reconnect from another machine; disabling it in Active Directory is left to
  the administrator.

## 5. Designed only (not built)

- **NFS servers.** Writes come from kernel `nfsd` threads with no per-client
  process; attribution needs the NFS server's own tracing (`nfsdcltrack`,
  eBPF on `nfsd4_write`). Not built.
- **macOS file sharing.** `smbd` on macOS is Apple's; Endpoint Security would
  name it as the writer, but mapping to a client needs `smbutil statshares`
  on the server side, which Apple does not provide. Not built.
- **SMB server ETW provider** (Microsoft-Windows-SMBServer) would name the
  session for each write without polling and close the small-file gap above.
  Not built.
- **Network firewalls / NAC** (blocking at the switch or the perimeter instead
  of on the server). Not built; the webhook's `remote` key carries what such an
  integration needs.
