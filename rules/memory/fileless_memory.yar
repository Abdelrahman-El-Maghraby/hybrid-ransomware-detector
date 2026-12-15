/*
 * Memory rules for runtime protection (core/fileless.py).
 *
 * These run against the memory of a running process that the fileless checks
 * flagged, or that wrote encrypted-looking files; never against files on disk
 * (the file scanner reads only rules/*.yar, not this folder). meta.severity:
 *   high    trips the runtime guard on its own
 *   medium  marks the process: it trips at RUNTIME_GUARD_NOTE_FILES files
 * New rules of a new layer; listed in the PR for review.
 */

rule Aegis_Memory_Test_Marker
{
    meta:
        description = "Aegis Sentinel's harmless in-memory test marker (tools/fileless_simulator.py), like EICAR for memory"
        severity = "high"
    strings:
        $m = "AEGIS-FILELESS-SIMULATOR::7d41c09e-memory-marker" ascii
    condition:
        $m
}

rule Reflective_Loader_In_Memory
{
    meta:
        description = "a reflectively loaded DLL's ReflectiveLoader export name in a process's memory"
        severity = "medium"
    strings:
        $export = "ReflectiveLoader" ascii fullword
        $alt = "_ReflectiveLoader@" ascii
    condition:
        any of them
}

rule Ransom_Note_Text_In_Memory
{
    meta:
        description = "ransom note text with a payment pointer held in a process's memory"
        severity = "medium"
    strings:
        $n1 = "all your files have been encrypted" nocase ascii wide
        $n2 = "your files are encrypted" nocase ascii wide
        $n3 = "your important files are encrypted" nocase ascii wide
        $p1 = "bitcoin" nocase ascii wide
        $p2 = ".onion" nocase ascii wide
        $p3 = "tor browser" nocase ascii wide
    condition:
        any of ($n*) and any of ($p*)
}
