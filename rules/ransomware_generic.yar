/*
    ransomware_generic.yar
    Original, generic ransomware-indicator rules for the Hybrid Ransomware
    Detection System. Written from scratch as structural heuristics, NOT copied
    from any third-party rule pack. They favour *combinations* of indicators to
    keep false positives low, and each rule carries a `severity` meta that the
    scoring matrix reads to weight the match.

    These are intentionally broad triage heuristics, not high-fidelity family
    signatures. Tune or extend them for your own environment.
*/

rule Ransom_Note_Language
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Vocabulary typical of a ransom note (files encrypted + how to pay)"
        severity    = "medium"
    strings:
        $enc1 = "your files have been encrypted" nocase wide ascii
        $enc2 = "all your files are encrypted"   nocase wide ascii
        $enc3 = "files have been locked"          nocase wide ascii
        $pay1 = "decryption key"                  nocase wide ascii
        $pay2 = "decrypt your files"              nocase wide ascii
        $pay3 = "restore your files"              nocase wide ascii
        $pay4 = "recovery key"                    nocase wide ascii
        $cur1 = "bitcoin"                         nocase wide ascii
        $cur2 = "btc wallet"                      nocase wide ascii
        $cur3 = "monero"                          nocase wide ascii
        $backup = /\b(uploaded|stored|saved) (in|to) (the |your )?backup account\b/ nocase wide ascii
        $self = "enter your recovery key" nocase wide ascii
        $demand = /\b(pay|payment|ransom|deadline|within|contact|write to|send|publish|leak|chat|mailbox)\b/ nocase wide ascii
        $address = "@" ascii
    condition:
        // at least one "encrypted" phrase AND one "how to recover/pay" phrase
        (any of ($enc*)) and (any of ($pay*) or any of ($cur*))
        // Only a self-service receipt can explain a recovery key. A backup
        // by itself cannot explain any demand, contact or recovery instruction.
        and (not ($backup and $self) or $demand or $address or any of ($cur*) or $pay1 or $pay2 or $pay3)
}

rule Crypto_Ransom_Extortion_Combo
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Encryption claim + payment demand + urgency/deadline"
        severity    = "high"
    strings:
        $e1 = "encrypted"        nocase wide ascii
        $e2 = "encryption"       nocase wide ascii
        $p1 = /\bpay\b/          nocase wide ascii      // M32: not "payroll", "payload"
        $p2 = "payment"          nocase wide ascii
        $p3 = "ransom"           nocase wide ascii
        $u1 = "within 24 hours"  nocase wide ascii
        $u2 = "within 48 hours"  nocase wide ascii
        $u3 = "deadline"         nocase wide ascii
        $u4 = "permanently delete" nocase wide ascii
        $u5 = "lost forever"     nocase wide ascii
        $y1 = "your files"       nocase wide ascii
        $y2 = "your data"        nocase wide ascii
        $y3 = "your network"     nocase wide ascii
        $y4 = "your documents"   nocase wide ascii
        $r1 = "decrypt"          nocase wide ascii
        $r2 = "bitcoin"          nocase wide ascii
        $r3 = "monero"           nocase wide ascii
        $r4 = ".onion"           nocase wide ascii
        // M32: what a note has and an advisory describing one does not: where
        // to pay or whom to quote, or an instruction to send the money
        $s1 = /\b(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b/ ascii wide          // a wallet
        $s2 = /\b(your|personal|unique|victim)[ _-]?(id|key)\b[ :]/ nocase ascii wide
        $s3 = /\b(send|transfer|buy|purchase|deposit)\b[^.!?\r\n]{0,40}\b(payment|bitcoin|btc|monero|xmr|ransom|usd)\b/ nocase ascii wide
    condition:
        // 4.4.0-beta.2: addressed to the victim ("your files ...") and note-sized;
        // dictionaries and licences contain every one of the other words.
        filesize < 2MB and (any of ($e*)) and (any of ($p*)) and (any of ($u*))
        and (any of ($y*)) and ($p3 or any of ($r*))   // translation bundles have the rest
        and ($r4 or any of ($s*))                      // M32: a note, not a report of one
        // Keep a note embedded in a larger document. Unrelated chapters do not add up.
        and (filesize <= 16KB or for any of ($p*) : (# > 128 or for any i in (1..#) : (
            any of ($e*) in (@[i]-16384..@[i]+16384) and any of ($y*) in (@[i]-16384..@[i]+16384)
            and any of ($u*) in (@[i]-16384..@[i]+16384)
            and any of ($s*, $r4) in (@[i]-16384..@[i]+16384))))
}

rule Bitcoin_Address_With_Payment_Context
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "A Bitcoin address string alongside payment/decrypt wording"
        validate_bitcoin = true
        severity    = "medium"
    strings:
        // Legacy (1/3...) and bech32 (bc1...) Bitcoin address shapes.
        $btc = /\b([bB][cC]1[a-zA-Z0-9]{11,71}|[13][1-9A-HJ-NP-Za-km-z]{24,34})\b/ ascii wide
        $ctx1 = /\bsend\b[^.!?\r\n]{0,60}(\.[0-9]{1,9}\s{0,4})?\b(bitcoin|btc|to|payment|funds)\b/ nocase wide ascii
        $ctx2 = /\b(pay|payment)\b/ nocase wide ascii
        $ctx3 = "wallet"   nocase wide ascii
        $ctx4 = "decrypt"  nocase wide ascii
        $coin1 = "bitcoin" nocase wide ascii
        $coin2 = "btc"     nocase wide ascii fullword
    condition:
        // 4.4.0-beta.2: the address shape alone matches random identifiers in
        // documentation and binaries, so the currency must be named as well.
        // 4.4.0: "btc", "pay" and "send" also turn up by chance inside the
        // base64 of an e-mail attachment, next to address-shaped runs; a bare
        // "BTC" now needs a ransom word (wallet / decrypt) too.
        filesize < 5MB and $btc and (any of ($ctx*))
        and ($coin1 or ($coin2 and ($ctx3 or $ctx4)))
}

rule PowerShell_Download_Cradle
{
    meta:
        author      = "hybrid-ransomware-detector"
        description = "Encoded / fileless PowerShell download-and-execute cradle"
        severity    = "high"
    strings:
        $ps   = "powershell" nocase wide ascii
        $enc  = /powershell(\.exe)?[^\r\n]{0,80}\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{20,}/ nocase ascii wide
        $enc2 = "-encodedcommand" nocase wide ascii
        $hid  = /\s-w(in|indowstyle)?\s{1,8}hidden/ nocase wide ascii
        $get1 = "downloadstring"    nocase wide ascii
        $get2 = "downloaddata"      nocase wide ascii
        $get3 = "invoke-webrequest" nocase wide ascii
        $get4 = "frombase64string"  nocase wide ascii
        $file = "downloadfile"      nocase wide ascii
        $iex  = /\biex\b([^|]|$|\|[a-z-]{1,50}(\s|$|["';]))/ nocase wide ascii
        $run1 = "start-process"     nocase wide ascii
        $run2 = "invoke-item"       nocase wide ascii
        $run3 = "shellexecute"      nocase wide ascii
        $run4 = /;\s{0,4}(start|saps|ii|cmd|&)\s/ nocase wide ascii
        $prog = /\.(exe|scr|dll|ps1|bat|cmd|vbs|js|hta|msi)['"]/ nocase wide ascii
    condition:
        // 4.4.0-beta.2: "-enc" must be followed by an encoded blob and "iex" must be
        // a word (both appeared in shell documentation); an option alone is not a cradle.
        // CR-52: nor is a download that nothing runs. "powershell" and "DownloadFile" anywhere
        // in a file were enough before; now it has to be run close by, or be a program that a
        // PowerShell command line fetches. "irm ... | iex" is left to the script and web
        // layers: that is how much ordinary software says it is installed.
        // CR-117: two words are looked for from the first 30 places of either one, which bounds
        // the time that a file made for it can cost. A comment with 31 copies of one word in
        // front of the command changes nothing then, and with both words that often in the
        // file, "far apart" can no longer be told and does not count.
        $enc or ($ps and (
            // A hidden launch plus an actual download within a script is
            // strong evidence even when documentation separates the two.
            ($hid and any of ($get1, $get2, $get3, $file) and
                (file_ext == "ps1" or file_ext == "psm1" or file_ext == "bat" or file_ext == "cmd"
                 or for any i in (1..30) : (
                    $hid in (@ps[i]..@ps[i]+256) or $ps in (@hid[i]-256..@hid[i]))
                 or (#ps > 30 and #hid > 30)))
            or for any of ($get*, $file) : (
                for any i in (1..30) : (
                    $hid in (@[i]-512..@[i]+512) or $enc2 in (@[i]-512..@[i]+512))
                or (# > 30 and (#hid > 30 or #enc2 > 30)))
            or for any of ($get*) : (
                for any i in (1..30) : ($iex in (@[i]-300..@[i]+300))
                or (# > 30 and #iex > 30))
            or for any i in (1..30) : (
                any of ($get*, $file) in (@hid[i]-512..@hid[i]+512)
                or any of ($get*, $file) in (@enc2[i]-512..@enc2[i]+512)
                or any of ($get*) in (@iex[i]-300..@iex[i]+300)
                or any of ($run*) in (@file[i]..@file[i]+300)
                or ($prog in (@file[i]..@file[i]+250) and $ps in (@file[i]-250..@file[i]))
                or ($file in (@prog[i]-250..@prog[i]) and $ps in (@prog[i]-500..@prog[i])))
            or for any of ($run*) : (
                for any i in (1..30) : ($file in (@[i]-300..@[i]))
                or (# > 30 and #file > 30))
            or (#prog > 30 and #file > 30)))
}
