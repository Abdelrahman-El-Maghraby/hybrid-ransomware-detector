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

## CR-88. What a Java launcher says

A launch declaration identifies a possible entry point. To test the
difference from behaviour, the reader resolves the class, name and type
of method references in the constant pool and walks instruction
boundaries in method bodies. It distinguishes unused references from
invocation instructions. It also records combinations across classes,
such as a network API and a process API, a decoder and a class loader,
or file enumeration, output and a cipher. These combinations describe
capabilities. They do not establish shared data, ordering, reachability,
actual execution or intent.

The reader follows the [JVM class format](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-4.html)
and [instruction layouts](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-6.html).
It runs inside existing extraction bounds, with additional limits of
2 MiB per class, 16 MiB per package and 32,768 constant-pool slots.
No class loader, compiler or Java process is involved. A separate
read-only audit reviewed every class across the 20 installed JARs,
including those beyond default inspection. Of 10,557 records, 42 had
a public static main method with the string-array descriptor. All eight
declared targets had that method. No record passed the restricted test
below. The separate audit does not make a limited product scan complete.

| ID | Classes | Selected instruction evidence from the separate audit |
| --- | ---: | --- |
| A1697 | 275 | Process, network, decoding, class loading and reflection |
| A1772 | 1,141 | Process, network, decoding, class loading and reflection |
| A1846 | 162 | Class loading, network, file access and reflection |
| A1864 | 44 | Network and reflection |
| A2040 | 13 | Process, network, file output and native loading |
| B1675 | 64 | Process, reflection and dynamic dispatch |
| B1752 | 572 | File enumeration, file output, cipher, class loading and reflection |
| B1850 | 133 | Native loading, class loading, network and reflection |
| A1782 | 980 | File enumeration, network, reflection and dynamic dispatch |
| A1813 | 111 | Dynamic dispatch |
| A1867 | 1,211 | Process, reflection and file output |
| A1975 | 80 | Native loading, class loading and reflection |
| A2044 | 6 | Native loading and file output |
| B1645 | 97 | Dynamic dispatch |
| B1728 | 542 | Process, network, class loading and reflection |
| B1745 | 1,612 | File enumeration, reflection and dynamic dispatch |
| B1919 | 58 | Dynamic dispatch |
| B2003 | 3,456 | File enumeration, file output, reflection and dynamic dispatch |
| A1666, B1991 | 0 | Neither contains classes. Their findings concern scripts. |

### Decision

Keep the program finding on all eight declared launchers. A general
discount for a main method, a matching class, ordinary-looking metadata,
or an absence of known calls would also reduce evidence on imitations.
No existing JavaScript or native program gets a discount from its Java
neighbours. Dynamic dispatch may be entirely ordinary and an API call
can be unreachable. They cannot establish harmless behaviour.

For a fully inspected, standalone two-record JAR, the scanner can
recognize a much narrower case. The manifest declares only its version
and target. The only class extends Object and has no fields or interfaces.
Every method, instruction and constant must be accounted for. The permitted
operations are a standard object constructor, return, and printing a
short fixed console line. Simple line and source metadata are optional.
The launcher stays visible for 10 points. Any unrecognized call or
instruction, added member, dispatch, unexplained constant, ambiguous
layout, truncated input, hidden entry point, inspection limit or other
member finding preserves the normal program score. The general integrity
reader can still report unsupported content. This is a restricted
semantic check, not a JVM verifier or a general test of package safety.

The first 43 inert tests produced 33 failures. Two ordinary controls
scored 35, 14 cases lacked structured Java evidence and 17 lacked the
class reader. Six further failures covered constructors, invocation sites
and instruction lengths. Three failures covered unreadable or over-budget
records and a compressed control. Two later failures exposed a missing
depth-limit flag and acceptance of a four-byte sequence outside Java's
modified UTF-8. All 60 Java checks and 289 related checks passed together.
The new fixtures contain data and symbolic references only. They are
never started.

## CR-89. A label beside a link

B1991 contains two JavaScript members and no classes. A command window
extended from a tool label to a link in a different string property.
The 20-point download claim made the score 55. Removing that claim
leaves the 35-point script finding. No script was trusted on the basis
of its package, its name, the property names or its destination.

For a single curl or wget finding in JavaScript the second pass checks
the original record, the command views and references to its fields.
Only independent URL literals in a named all-string record qualify.
The same name and URL must be present in the source. A separate command,
program switch, recognized launcher, field access, simple alias,
ambiguous runner argument, encoded URL or exhausted budget retains the
evidence. Only the disputed URL schemes are masked for a second command
scan. The 400-character rule for finding commands is unchanged.

The initial checks failed on six data examples and one packaged script.
Further red tests covered incomplete inspections, dynamic callers,
distant and nested arguments, option strings, function definitions,
templates, decoded text, indirect use and the repeated-record limit.
A package with the same fields plus a separate command retains at least
55. The check distinguishes syntax within a bounded scan. It cannot
resolve arbitrary JavaScript data flow or prove the script harmless.

B2003 remains at 100. Both names have a document extension before the
script extension. The four lines of hexadecimal data in one member say
nothing about the other, which registers a function. Both are callable
as scripts by name. The extraction and deep inspection limits are
independent. An inert copy with both shapes and more than 500 additional
members kept all three findings (60, 35 and 10 before the cap).

## CR-90. The two original archive alarms

A543 forwards parameters to a chosen program. B872 contains an
independent Mach-O executable. Both behaviours occur in ordinary
software. The file layout and supporting modules cannot show who will
control the target or what the executable will do. Keep the 35-point
program finding in each. The same reasoning applies to the five
non-launcher JARs with scripts or native code. Their calls, launchable
objects or incomplete inspection leave no defensible general reduction.

Two inert tar controls exposed a separate error. A single project
descriptor counted both as a project and as an extra settings file.
Adding a module then looked like three kinds of supporting file. For
standalone programs each descriptor now counts once. A separate settings
file still counts. The previous treatment of a native project component
is restricted to developer assets with a thin Mach-O header that does
not declare an executable. The header does not authenticate a component.

Generic supporting files cannot explain away a thin Mach-O executable
identified during extraction, or a batch file that appears to forward
its arguments. The existing check for a matching application bundle
still ties its evidence to its own executable. A batch file beyond the
64 KiB read or without readable content retains its finding. Plain
output and remark lines are distinguished from command chains. This
does not interpret arbitrary shell syntax or cover every native format.
The earlier project heuristics for other file types still have limits.

Fifteen controls initially lacked the program finding, as did one
oversized command file. The first fix incorrectly flagged three display
or remark controls. Two further failures involved a PE and an ELF
under a developer resource suffix. The corrected implementation passed
218 focused checks covering archives, Java and regular expression costs.

## CR-103 to CR-105. A Java library is judged by its code (2026-12-29)

The 35 points are about a person who opens an archive and starts something
in it. Nobody opens a `.jar` that way: it is started as a whole, or another
program loads it. So a `.jar` that is scanned as itself should get its points
from what its code does. Four ways to do that were tried on the 20 packages,
on the 80 older attack controls and on 44 new ones that Java can start. The
44 were also tried as a library that nothing starts, beside a harmless script.

| Design: the 35 points stay when | Older controls lost | New controls lost | As a library | Packages below 35 |
| --- | ---: | ---: | ---: | ---: |
| A. the reading is incomplete, or dangerous actions are connected or combined | 1 of 80 | 32 of 44 | 34 of 44 | 13 of 20 |
| A2. as A, any two strong abilities count as combined | 1 | 32 | 34 | 10 |
| B. as A, combined only within one class or its neighbours | 1 | 34 | 36 | 13 |
| **C. Java can start it, or a class names a way to start a program or to load code** | **0** | **0** | 14 | 7 |

A, A2 and B are not acceptable: a launch class that builds one command at run
time, or calls by reflection, would lose its alarm. C was built. The 14 that
C does not catch encrypt or collect files by themselves, but nothing starts
them when the file is opened, and without the harmless script beside them
they had no points before either.

"Now" is the result at `683ca5f`. All 20 were read again without starting one.

| ID | Before | Now | Why |
| --- | ---: | ---: | --- |
| A1666 | 35 | 10 | Library. Six scripts in folders and inner packages, no class starts or loads anything. |
| A1782 | 45 | 10 | The same, one shell script. |
| A1813 | 35 | 10 | The same, three modules. |
| B1645 | 35 | 10 | The same, two scripts. |
| B1919 | 35 | 10 | The same, one script. |
| B1991 | 35 | 10 | The same, two scripts. |
| B2003 | 100 | 10 | The same. `page.html.js` in a folder of a library deceives nobody. |
| B1745 | 30 | 20 | The two scripts with `Invoke-Expression` keep their 20 points. The other 10 were for classes that the class reader had read. |
| A1697 | 35 | **50** | Java can start it. The scan now reaches two files named `.png` that hold script text. |
| A1772 | 45 | 35 | Java can start it, and it starts programs and defines classes. |
| A1846 | 35 | 35 | Java can start it, and it defines classes and runs scripts. |
| A1864 | 35 | 35 | Java can start it, and it calls a library that is not in the package. |
| A2040 | 35 | 35 | Java can start it. It holds Windows programs and may start one of them. |
| B1675 | 35 | 35 | Java can start it, and it starts programs. |
| B1752 | 45 | 35 | Java can start it, and it calls by reflection. |
| B1850 | 35 | 35 | Java can start it, and it loads native code and defines classes. |
| A1867 | 65 | 55 | Library with a PowerShell script at the top level that calls `Start-Process` (20). |
| A1975 | 35 | 35 | Library with eight native libraries, and it may start one of them. |
| A2044 | 35 | 35 | Library with two native programs, and it may start one of them. |
| B1728 | 45 | 35 | Library with a script, whose classes start programs and define classes. |

Eight of the 20 no longer alarm. The other twelve can start, load or run
something, and nothing in the file says that this is harmless. They keep
their alarm. The band of A1697 rises to High. The two pictures are no
pictures, so that finding is right, even if the package is ordinary.

The other 982 ordinary packages have no new alarm. The same reading now
covers packages without any program in them, which had no points before:
connected dangerous actions give 35. None of the 1,002 has any.
