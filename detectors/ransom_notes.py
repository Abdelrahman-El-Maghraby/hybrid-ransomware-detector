"""Short, local combinations of an encryption claim and a demand in text files.

The reader does not run script analysis or forward note text to any service.
Only the presence of the combination leaves this module.
"""

from __future__ import annotations

import re
from typing import List, Optional

MAX_NOTE_BYTES = 1024 * 1024
_WINDOW = 1536
_ACCENTS = str.maketrans({c: base for base, letters in (
    ("a", "àáâãä"), ("c", "ç"), ("e", "èéêë"), ("i", "ìíîï"),
    ("n", "ñ"), ("o", "òóôõö"), ("u", "ùúûü")) for c in letters})
_COMBINING = re.compile(r"[\u0300-\u036f]")
_CURRENCY = re.compile(r"\b(?:btc|bitcoins?|monero|xmr|crypto(?:currency)?)\b")
_ENGLISH = re.compile(
    r"\b(?:your|all)\b[^\n.!?]{0,144}\b(?:files|documents|photos|databases|data)\b"
    r"[^\n.!?]{0,80}\b(?:encrypted|locked)\b")
_DECRYPTOR = re.compile(r"\b(?:our decrypt(?:or|er)|decryption (?:software|tool|program)|decrypt(?:or|er))\b")
_CONTACT = re.compile(r"\b(?:contact us|write (?:to |us)|send your (?:personal )?id|only we|exclusively|buy|purchase)\b")
_PRICE = re.compile(r"\b(?:price (?:will )?(?:increase[sd]?|double[sd]?)|deadline|within \d{1,3} hours?)\b")
_PORTAL = re.compile(r"\b(?:tor browser|onion|payment|pay|personal id)\b")
_RECOVER = re.compile(r"\b(?:decrypt|recover|restore|unlock|return) (?:your |the |all )?(?:files|data|documents|them)\b")
_PAY = re.compile(r"\b(?:pay|payment|send|transfer)\b")

# Require both payment and recovery language around a claim. Spelling is
# folded before matching, including the German ue transcription.
_OTHER = (
    (re.compile(r"\b(?:sus|tus) (?:archivos|documentos) [^.!?]{0,60}\b(?:cifrados|encriptados)\b"),
     re.compile(r"\b(?:pagar|pague|paga|envie)\b"), re.compile(r"\b(?:recuperar|descifrar)\w*\b")),
    (re.compile(r"\b(?:seus|os) (?:arquivos|ficheiros) [^.!?]{0,60}\b(?:criptografados|cifrados|encriptados)\b"),
     re.compile(r"\b(?:pagar|pague|envie)\b"), re.compile(r"\b(?:recuperar|descriptografar)\w*\b")),
    (re.compile(r"\b(?:vos|tes) (?:fichiers|documents) [^.!?]{0,60}\b(?:chiffres|cryptes)\b"),
     re.compile(r"\b(?:payez|payer|envoyez|verser)\b"), re.compile(r"\b(?:recuperer|dechiffrer|restaurer)\b")),
    (re.compile(r"\b(?:ihre|deine) (?:dateien|dokumente) [^.!?]{0,60}\bverschlue?sselt\b"),
     re.compile(r"\b(?:zahlen|bezahlen|senden|uberweisen)\b"),
     re.compile(r"\b(?:wiederherzustell\w*|wiederherstell\w*|entschlue?sseln)\b")),
)


def _demand(text: str) -> bool:
    currency = _CURRENCY.search(text)
    if _ENGLISH.search(text):
        if _DECRYPTOR.search(text) and _CONTACT.search(text):
            return True
        if _PRICE.search(text) and _PORTAL.search(text):
            return True
        if currency and _RECOVER.search(text) and _PAY.search(text):
            return True
    return bool(currency and any(claim.search(text) and pay.search(text) and recover.search(text)
                                 for claim, pay, recover in _OTHER))


def contains_demand(path: str, data: Optional[bytes], omitted: List[str]) -> bool:
    if data is None:
        with open(path, "rb") as stream:
            data = stream.read(MAX_NOTE_BYTES + 1)
    if len(data) > MAX_NOTE_BYTES:
        omitted.append("ransom note text beyond the inspection limit")
        data = data[:MAX_NOTE_BYTES]
    if data.startswith((b"\xfe\xff", b"\xff\xfe")):
        text = data.decode("utf-16", errors="replace")
    else:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("latin-1")
    folded = _COMBINING.sub("", text.replace("\0", "").casefold().translate(_ACCENTS))
    normal = re.sub(r"\s+", " ", folded)
    return any(_demand(normal[i:i+_WINDOW]) for i in range(0, len(normal), _WINDOW // 2))
