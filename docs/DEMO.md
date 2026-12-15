# Demo: ransomware stopped, files restored (3 minutes)

A script you can run live or record. The "ransomware" is the harmless
simulator (`tools/encryption_simulator.py`): it overwrites throwaway files with
random bytes and drops a ransom-note-named text file, only in a folder the demo
makes under the system temporary folder. No real malware is used or needed.

Claude cannot record the video; this page and `tools/demo_guard.py` are
everything needed to record it.

## Run it

Best stop times come from the strong event sources:

- Linux: `sudo python tools/demo_guard.py --pause 3 --keep` (fanotify)
- Windows: an administrator terminal, `python tools\demo_guard.py --pause 3 --keep` (ETW)
- macOS or no admin rights: `python tools/demo_guard.py --pause 3 --keep` (best-effort source; slower, still stops it)

Options: `--files 200` documents, `--no-note` (no ransom note, so the guard
trips on speed alone, after about 10 files), `--keep` (leave the folder to show
it in a file manager). Exit status 0 means stopped and every file restored.

Rehearse once with `--pause 0` to check the machine. Record in a terminal at
least 100 columns wide with a large font.

## Shot list

| Time | Screen | Say |
|---|---|---|
| 0:00 to 0:20 | Title card: "Aegis Sentinel: stopping ransomware while it runs" | "Most scanners look at files before they open. Ransomware does its damage while it runs. This is what Aegis does about that." |
| 0:20 to 0:40 | Terminal, run the command; step 1 lists the documents. Optional: file manager showing the folder | "Here's a folder of ordinary documents: reports, invoices, notes." |
| 0:40 to 1:00 | Step 2: guard on, event source, last good copies kept | "Aegis watches the folder. On Linux it uses fanotify, on Windows ETW. It also keeps a last good copy of each file." |
| 1:00 to 1:30 | Step 3: the encryptor starts; the RUNTIME PROTECTION line appears | "Now a ransomware simulator starts encrypting the files, the way real families do: it drops a ransom note and overwrites file after file." |
| 1:30 to 2:00 | Step 4: STOPPED, seconds, files encrypted before the stop; file manager showing a few files as random bytes | "Aegis saw the pattern and stopped the process in under a second. A few files were hit before the stop." |
| 2:00 to 2:30 | Step 5: files restored, byte-for-byte match; open one restored file | "Those files come back from the last good copies, byte for byte. The rest were never touched." |
| 2:30 to 3:00 | ATT&CK mapping page or README, then the repository link | "It maps to MITRE ATT&CK T1486 and T1490, it's open source, and the numbers are in the benchmark. Real-malware results come after the VM test." |

## What to say if asked

- **Is that real ransomware?** No, a harmless simulator with the same file
  behaviour. Real-malware testing is planned in an isolated VM.
- **What about very fast encryptors?** One that finishes a whole folder in tens
  of milliseconds finishes before any notification-based monitor can act; file
  recovery is the fallback (`docs/RUNTIME_PROTECTION.md`, section 4).
- **What does it cost?** See `tools/guard_benchmark.py` and the benchmark PR:
  under 1% of a core idle and about 2% under office load on Linux.
