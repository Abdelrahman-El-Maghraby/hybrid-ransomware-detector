/*
    ransomware_encryptors.yar
    Original rules (Claude Duet test) for encryptors that the PE-centred rules
    do not see: ransomware written as PowerShell, Python or Windows Script Host
    code, and programs that overwrite the disk's boot record with a ransom
    screen. Each rule needs the whole chain - walk the folders, encrypt, remove
    the original, and ransom wording - so a backup or encryption utility that
    only encrypts does not match. Written from scratch; checked against a
    benign corpus of system files, Python packages and scripts (see
    docs/YARA_RULES_ENCRYPTORS.md).
*/

rule PowerShell_Recursive_File_Encryption
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "PowerShell that walks folders, AES-encrypts each file, removes the original and leaves ransom wording"
        severity    = "high"
        mitre       = "T1486"
    strings:
        $w1 = "Get-ChildItem"                 nocase ascii wide
        $w2 = "EnumerateFiles"                nocase ascii wide
        $w3 = "GetFiles("                     nocase ascii wide
        $r1 = "-Recurse"                      nocase ascii wide
        $r2 = "AllDirectories"                nocase ascii wide
        $a1 = "AesManaged"                    nocase ascii wide
        $a2 = "AesCryptoServiceProvider"      nocase ascii wide
        $a3 = "RijndaelManaged"               nocase ascii wide
        $a4 = "Cryptography.Aes]::Create"     nocase ascii wide
        $e  = "CreateEncryptor"               nocase ascii wide
        $d1 = "Remove-Item"                   nocase ascii wide
        $d2 = "[System.IO.File]::Delete"      nocase ascii wide
        $d3 = "Rename-Item"                   nocase ascii wide
        $d4 = "Move-Item"                     nocase ascii wide
        $n1 = "bitcoin"                       nocase ascii wide
        $n2 = "monero"                        nocase ascii wide
        $n3 = "ransom"                        nocase ascii wide
        $n4 = "your files"                    nocase ascii wide
        $n5 = ".onion"                        nocase ascii wide
    condition:
        filesize < 2MB and any of ($w*) and any of ($r*) and any of ($a*) and $e
        and any of ($d*) and any of ($n*)
}

rule Python_Recursive_File_Encryption
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Python that walks folders, encrypts each file, removes the original and leaves ransom wording"
        severity    = "high"
        mitre       = "T1486"
    strings:
        $w1 = "os.walk("                      ascii wide
        $w2 = ".rglob("                       ascii wide
        $w3 = "recursive=True"                ascii wide
        $c1 = "Fernet("                       ascii wide
        $c2 = "AES.new("                      ascii wide
        $c3 = "algorithms.AES("               ascii wide
        $c4 = "ChaCha20"                      ascii wide
        $c5 = "Salsa20.new("                  ascii wide
        $e  = ".encrypt("                     ascii wide
        $d1 = "os.remove("                    ascii wide
        $d2 = "os.unlink("                    ascii wide
        $d3 = ".unlink("                      ascii wide
        $d4 = "os.rename("                    ascii wide
        $n1 = "bitcoin"                       nocase ascii wide
        $n2 = "monero"                        nocase ascii wide
        $n3 = "ransom"                        nocase ascii wide
        $n4 = "your files"                    nocase ascii wide
        $n5 = ".onion"                        nocase ascii wide
    condition:
        filesize < 5MB and any of ($w*) and any of ($c*) and $e and any of ($d*)
        and any of ($n*)
}

rule WSH_Script_File_Encryption
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "JScript or VBScript that walks folders with FileSystemObject, encrypts files, deletes the originals and leaves ransom wording"
        severity    = "high"
        mitre       = "T1486"
    strings:
        $fso = "Scripting.FileSystemObject"   nocase ascii wide
        $sub = "SubFolders"                   nocase ascii wide
        $c1  = "CryptoJS.AES.encrypt"         nocase ascii wide
        $c2  = "CAPICOM.EncryptedData"        nocase ascii wide
        $c3  = "Cryptography.RijndaelManaged" nocase ascii wide
        $d1  = "DeleteFile"                   nocase ascii wide
        $d2  = "MoveFile"                     nocase ascii wide
        $n1  = "bitcoin"                      nocase ascii wide
        $n2  = "monero"                       nocase ascii wide
        $n3  = "ransom"                       nocase ascii wide
        $n4  = "your files"                   nocase ascii wide
        $n5  = ".onion"                       nocase ascii wide
    condition:
        filesize < 2MB and $fso and $sub and any of ($c*) and any of ($d*) and any of ($n*)
}

rule Boot_Record_Overwrite_With_Ransom_Screen
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Windows program that opens the first physical disk for writing and carries a ransom message (boot-record ransomware or wiper)"
        severity    = "critical"
        mitre       = "T1561.002"
    strings:
        $disk = "\\\\.\\PhysicalDrive0"       nocase ascii wide
        $w1   = "WriteFile"                   ascii
        $w2   = "DeviceIoControl"             ascii
        $n1   = "bitcoin"                     nocase ascii wide
        $n2   = "your files"                  nocase ascii wide
        $n3   = "ransom"                      nocase ascii wide
        $n4   = "decryption key"              nocase ascii wide
        $n5   = "files are encrypted"         nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and $disk and any of ($w*) and any of ($n*)
}
