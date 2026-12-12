# YARA rules for script and boot-record encryptors

`rules/ransomware_encryptors.yar` adds four original rules (Claude Duet test,
2026-12-12) for encryptors that the PE-centred rules do not see. Each rule needs
the whole chain in one file: walk the folders, encrypt, remove the original, and
ransom wording (bitcoin, monero, ransom, "your files", a `.onion` address). A
backup or encryption tool that only encrypts does not match.

| Rule | Severity | MITRE | Matches |
|---|---|---|---|
| `PowerShell_Recursive_File_Encryption` | high | T1486 | PowerShell (plain or UTF-16) that walks folders, AES-encrypts each file and deletes it |
| `Python_Recursive_File_Encryption` | high | T1486 | Python that walks folders with `os.walk`/`glob`, encrypts with a crypto library and removes the original |
| `WSH_Script_File_Encryption` | high | T1486 | VBScript / JScript run by Windows Script Host that walks folders, encrypts and deletes |
| `Boot_Record_Overwrite_With_Ransom_Screen` | critical | T1561.002 | a Windows program (MZ) that opens the physical disk for writing and carries a ransom screen |

They score through the existing YARA weights (`W_YARA` by the top severity,
`W_YARA_EXTRA` for each further rule). No existing rule, weight or threshold
changed.

## False-alarm check

- Benign sweep of these four rules only: 176,023 files under `/usr`, `/etc`,
  `/opt`, `/root` and a Python virtual environment (system binaries, Python
  packages, shell and Perl scripts): 0 matches. The repository's own code and
  docs (171 files): 0 matches.
- The corpus had few Windows scripts (4 `.ps1`, 50 `.js`), so the PowerShell and
  WSH rules are the least measured. Run them over your own admin scripts before
  relying on them.
- Tests (`tests/test_yara_encryptor_rules.py`) give each rule a harmless
  positive and a near miss that lacks one link of the chain, plus an article
  that describes ransomware without being a program.
- Not measured on real ransomware samples.
