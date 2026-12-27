# Review of the two installed-file draws

The original results in [section 41](VERIFICATION_MATRIX.md) stand. The
first draw went from 5 to 10 alarms, then to 12 in development. The second
went from 3 to 10. Both are now development data. A and B below are their
respective zero-based indices, independent of names or vendors. Only
counts and structural evidence are published.

## CR-87. Inventory before changing any scores

Rescanned all 22 alarms and the six previously cleared cases on the
implementation at `f9eccc7`. All scores and statuses agreed with the
saved results. The two tar archives used gzip compression. The other 20
files used the Java archive format (JAR). None was started.

The points below are before this review. **Program** is
`archive_executable` (35 once per archive). **Limit** is
`archive_partially_scanned` (10 when extraction omits members).
**Behaviour** is `archive_member:script_behaviour` (20 from the highest
scoring member in these cases). **Names** is `archive_double_extension`
(60 once). The separate limit of 25 full member scans does not add
points. The last column counts extracted members outside that budget,
separately from any omitted at extraction. A zero in that column does
not establish complete coverage.

### Programs in compressed tar archives

| ID | Points | Reason and observed cause | Outside full scans |
| --- | ---: | --- | ---: |
| A543 | 35 | Program 35. A CMD launcher runs a selected executable or Node with forwarded arguments. | 0 |
| B872 | 35 | Program 35. An extensionless Mach-O executable (file type 2). Five JavaScript files were listed as packaged and did not supply the points. Several call a child process. | 29 |

### JARs with a declared launch class

| ID | Points | Reason and observed cause | Outside full scans |
| --- | ---: | --- | ---: |
| A1697 | 35 | Program 35. Matching launcher, 275 classes. | 303 |
| A1772 | 45 | Program 35 and limit 10. Matching launcher, 655 members omitted. | 475 |
| A1846 | 35 | Program 35. Matching launcher, 162 classes. | 208 |
| A1864 | 35 | Program 35. Matching launcher, 44 classes. | 23 |
| A2040 | 35 | Program 35. Matching launcher. Three Windows executables and three libraries were treated as packaged. | 0 |
| B1675 | 35 | Program 35. Matching launcher, 64 classes. | 44 |
| B1752 | 45 | Program 35 and limit 10. Matching launcher, 77 members omitted. | 475 |
| B1850 | 35 | Program 35. Matching launcher, 133 classes. Signature files do not establish safety. | 118 |

### JARs with native code or system scripts

| ID | Points | Reason and observed cause | Outside full scans |
| --- | ---: | --- | ---: |
| A1782 | 45 | Program 35 and limit 10. A shell script with evaluation syntax, 521 members omitted. | 475 |
| A1867 | 65 | Program 35, behaviour 20 and limit 10. A PowerShell script calls Start-Process, 716 members omitted. | 475 |
| A1975 | 35 | Program 35. Two Mach-O libraries, five ELF shared objects with entry points and one Windows library. | 66 |
| A2044 | 35 | Program 35. Two extensionless ELF files with entry points, including an executable. | 0 |
| B1745 | 30 | Behaviour 20 and limit 10. Two of three packaged PowerShell scripts contain Invoke-Expression, 1,176 members omitted. | 475 |

### JARs with JavaScript

| ID | Points | Reason and observed cause | Outside full scans |
| --- | ---: | --- | ---: |
| A1666 | 35 | Program 35. Six scripts and matching compressed copies. A copy is reproducible by the sender. | 7 |
| A1813 | 35 | Program 35. Three modules with imports, including process references. | 97 |
| B1645 | 35 | Program 35. Two short function examples, one with markup embedded in the source. | 210 |
| B1728 | 45 | Program 35 and limit 10. Script with evaluation syntax, 53 members omitted. | 475 |
| B1919 | 35 | Program 35. Minified browser code with dynamic evaluation and document APIs. | 48 |
| B1991 | 55 | Program 35 and behaviour 20. Two scripts. The command detector associated curl labels with neighbouring documentation links. | 0 |
| B2003 | 100 | Names 60, program 35 and limit 10, capped at 100. Two names end in .html.js. One member holds functions and a top-level call, the other four 32-digit hexadecimal lines. 3,198 members omitted. | 475 |

A2040 and A2044 reported unsupported content. The other 20 were partial.
References and names alone do not prove a particular path runs or a file
is malicious. No package, script or native program was run to test this.

### The original eight

A543 and B872 are the two retained alarms. Six had already fallen below
Medium by `f9eccc7`. All six were rechecked, including the residual
archive limit.

| ID | Type | Earlier score | Before this review | Earlier cause |
| --- | --- | ---: | ---: | --- |
| A1878 | JAR | 40 | 10 | Payment-context rule. The member limit remains. |
| A3097 | PDF | 70 | 0 | Encrypted-content finding |
| A4515 | SVG | 40 | 0 | Active-content finding |
| A4752 | SVG | 40 | 0 | Active-content finding |
| B168 | DLL | 40 | 0 | Payment-context rule |
| B420 | DLL | 65 | 0 | PowerShell download rule |
