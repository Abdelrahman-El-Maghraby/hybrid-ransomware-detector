/*
    office_dropper.yar
    Original YARA heuristics for weaponised document droppers (Office macros and
    malicious PDFs). Complements the olevba macro layer: olevba parses VBA
    semantically, while these rules catch indicator strings directly in the file
    bytes (useful for OOXML containers and PDFs). Written from scratch.
*/

// file_ext is passed by the scanner (lower-case extension without the dot).
private rule Doc_Like_Extension
{
    condition:
        file_ext matches /^(html?|xhtml|md|markdown|rst|txt|pdf|svg|json|css)$/
}

private rule Program_Extension
{
    condition:
        file_ext matches /^(exe|dll|sys|ocx|cpl|drv|efi|mui|scr|com|msi|pyd|node|ax|winmd)$/
}

// Names that claim a document, picture, media file, archive or message
// (2026-12-13, owner's decision on Embedded_Executable_In_Document).
private rule Document_Claiming_Extension
{
    condition:
        file_ext matches /^(pdf|rtf|txt|csv|tsv|md|markdown|rst|log|html?|xhtml|mht|mhtml|xml|json|ya?ml|svg|doc[xm]?|dot[xm]?|xls[xmb]?|xlt[xm]?|ppt[xm]?|pps[xm]?|pot[xm]?|od[tspg]|one|wps|wpd|hwp|pages|numbers|key|epub|mobi|jpe?g|png|gif|bmp|tiff?|webp|ico|heic|heif|avif|psd|mp3|wav|flac|ogg|m4a|aac|wma|mp4|m4v|mov|avi|mkv|wmv|webm|mpe?g|3gp|zip|rar|7z|tar|gz|tgz|bz2|xz|cab|iso|img|eml|msg|vcf|ics)$/
}

rule Office_Macro_AutoExec_Execution
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "VBA auto-run trigger combined with a process/shell primitive"
        severity    = "high"
    strings:
        $a1 = "AutoOpen"        nocase wide ascii
        $a2 = "Auto_Open"       nocase wide ascii
        $a3 = "Document_Open"   nocase wide ascii
        $a4 = "Workbook_Open"   nocase wide ascii
        $a5 = "AutoExec"        nocase wide ascii
        $x1 = "Shell"           nocase wide ascii
        $x2 = "WScript.Shell"   nocase wide ascii
        $x3 = "CreateObject"    nocase wide ascii
        $x4 = "powershell"      nocase wide ascii
        $x5 = "cmd.exe"         nocase wide ascii
        $vb = "Attribute VB_"   ascii wide
    condition:
        // 4.4.0-beta.2: only in Office binaries (OLE), Word 2003 XML / MHTML
        // exports, or VBA source - the words also occur in manuals and scripts.
        // 4.4.0: small web pages and text are manuals, not macros.
        (uint32(0) == 0xE011CFD0 or $vb or (filesize < 64KB and not Doc_Like_Extension))
        and (any of ($a*)) and (any of ($x*))
}

rule Office_Macro_Payload_Download
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "VBA networking primitives used to pull a remote payload"
        severity    = "high"
    strings:
        $n1 = "URLDownloadToFile" nocase wide ascii
        $n2 = "MSXML2.XMLHTTP"    nocase wide ascii
        $n3 = "WinHttp.WinHttpRequest" nocase wide ascii
        $n4 = "ADODB.Stream"      nocase wide ascii
        $h1 = "http://"           nocase wide ascii
        $h2 = "https://"          nocase wide ascii
        $vb = "Attribute VB_"     ascii wide
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
    condition:
        // 4.4.0-beta.2: Office binaries, VBA source or small dropped scripts only
        // 4.4.0: small web pages and text are manuals, not macros.
        ($ole at 0 or $vb or (filesize < 64KB and not Doc_Like_Extension))
        and (any of ($n*)) and (any of ($h*))
}

rule PDF_AutoLaunch_Action
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "PDF that auto-runs JavaScript or launches an external program"
        severity    = "medium"
    strings:
        $pdf  = "%PDF-"
        $oa   = "/OpenAction"
        // Two letters are common in the packed pictures of a PDF: these names count only
        // where a value follows, as the syntax of a PDF has it.
        $aa   = /\/AA([\x00\t\n\f\r ]{0,20}(<<|%)|[\x00\t\n\f\r ]{1,20}[0-9]{1,10}[\x00\t\n\f\r ])/
        $js   = "/JavaScript"
        $js2  = /\/JS([\x00\t\n\f\r ]{0,20}[(<%]|[\x00\t\n\f\r ]{1,20}[0-9]{1,10}[\x00\t\n\f\r ])/
        $lnch = "/Launch"
    condition:
        $pdf at 0 and (($oa or $aa) and ($js or $js2 or $lnch))
}

rule Embedded_Executable_In_Document
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Windows PE executable (MZ header at offset 0) masquerading as a document"
        severity    = "high"
    strings:
        // MZ DOS header followed (loosely) by the PE signature.
        $mz = { 4D 5A }
        $pe = "PE\x00\x00"
        $dos_stub = "This program cannot be run in DOS mode"
    condition:
        // 4.4.0: a program named as a program is not masquerading (it was
        // firing on every .exe/.dll); archive / mail layers judge delivered ones.
        // 2026-12-13 (owner's decision): only a name that claims a document,
        // picture, media file, archive or message is masquerading. A program
        // with no extension or a neutral one (.bin, a kernel's version suffix)
        // claims nothing; the PE layer judges it. Before, Go's 4 MinGW test
        // programs scored High (65) through this rule.
        $mz at 0 and ($pe or $dos_stub) and Document_Claiming_Extension and not Program_Extension
}

rule Equation_Editor_Object_In_RTF
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "RTF document embedding a Microsoft Equation Editor 3.0 object (CVE-2017-11882 / CVE-2018-0802 carrier; the component was removed from Office in 2018)"
        severity    = "high"
    strings:
        $rtf       = "{\\rt"
        $eq_name   = "Equation.3" nocase ascii wide
        $eq_hex    = "4571756174696f6e2e33" nocase          // "Equation.3" as RTF hex
        $clsid_hex = "02ce020000000000c000000000000046" nocase
    condition:
        $rtf at 0 and any of ($eq*, $clsid_hex)
}

rule Equation_Editor_Object_In_Office_Binary
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Legacy Office file (OLE) embedding a Microsoft Equation Editor 3.0 object; old documents with real equations also match, hence medium"
        severity    = "medium"
    strings:
        $eq_name   = "Equation.3" nocase ascii wide
        $clsid_bin = { 02 CE 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
    condition:
        uint32(0) == 0xE011CFD0 and any of them
}
