"""Short, local combinations of an encryption claim and a demand, in text files, pages and documents.

The reader does not run script analysis or forward note text to any service.
Only the presence of the combination leaves this module.
"""

from __future__ import annotations

import re
from typing import List, Optional

from .payment_address import bitcoin_address

MAX_NOTE_BYTES = 1024 * 1024
_WINDOW = 1536
_SHORT = 12_000                             # characters: a longer page or document reports about notes
_MARKS = (b"\xfe\xff", b"\xff\xfe")
_ACCENTS = str.maketrans({c: base for base, letters in (
    ("a", "àáâãä"), ("c", "ç"), ("e", "èéêë"), ("i", "ìíîï"),
    ("n", "ñ"), ("o", "òóôõö"), ("u", "ùúûü")) for c in letters})
_COMBINING = re.compile(r"[\u0300-\u036f]")
_CURRENCY = re.compile(r"\b(?:btc|bitcoins?|monero|xmr|crypto(?:currency)?)\b")
_ENGLISH = re.compile(r"\b(?:(your|all)|(files|documents|photos|databases|data)|encrypted|locked)\b|[.!?]")
_DECRYPTOR = re.compile(r"\b(?:our decrypt(?:or|er)|decryption (?:software|tool|program)|decrypt(?:or|er))\b")
_CONTACT = re.compile(r"\b(?:contact us|write (?:to |us)|send your (?:personal )?id|only we|exclusively|buy|purchase)\b")
_PRICE = re.compile(r"\b(?:price (?:will )?(?:increase[sd]?|double[sd]?)|deadline|within \d{1,3} hours?)\b")
_PORTAL = re.compile(r"\b(?:tor browser|onion|personal id)\b")
_RECOVER = re.compile(r"\b(?:decrypt|recover|restore|unlock|return) (?:your |the |all )?(?:files|data|documents|them)\b")
_PAY = re.compile(r"\b(?:pay|payment|send|transfer)\b")
_ONION = re.compile(r"\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b", re.I)
_COIN = re.compile(r"\b(?:[13][1-9A-HJ-NP-Za-km-z]{24,34}|bc1[02-9ac-hj-np-z]{11,71})\b")
_MONERO = re.compile(r"\b[48][1-9A-HJ-NP-Za-km-z]{94}\b")
_ID = re.compile(r"\b(?:personal|personliche|decryption|victim|unique|your|this|ihre|su|votre) id\b"
                 r"|\bid personal\b|\bid ?[:=#] ?[0-9a-f-]{6}")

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


def _claimed(text: str) -> bool:
    """`your` or `all`, at most 144 characters later `files`, at most 80 later `encrypted`, in one sentence."""
    owner = things = -MAX_NOTE_BYTES
    for m in _ENGLISH.finditer(text):
        if m[0] in ".!?":
            owner = things = -MAX_NOTE_BYTES
        elif m[1]:
            owner = m.end()
        elif m[2]:
            things = m.end() if m.start() - owner <= 144 else things
        elif m.start() - things <= 80:
            return True
    return False


def _demand(text: str) -> bool:
    currency = _CURRENCY.search(text)
    wanted = ((_DECRYPTOR.search(text) and _CONTACT.search(text))
              or (_PRICE.search(text) and _PORTAL.search(text))
              or (currency and _RECOVER.search(text) and _PAY.search(text)))
    if wanted and _claimed(text):
        return True
    return bool(currency and any(claim.search(text) and pay.search(text) and recover.search(text)
                                 for claim, pay, recover in _OTHER))


def _answer(text: str, normal: str) -> bool:
    """Where to pay or whom to ask for: what a text about ransomware leaves out."""
    return bool(_ONION.search(text) or _MONERO.search(text)
                or any(bitcoin_address(m[0].encode()) for m in _COIN.finditer(text))
                or (_ID.search(normal) and (_CURRENCY.search(normal) or _PAY.search(normal))))


def _decoded(data: bytes) -> str:
    if data.startswith(_MARKS):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _normal(text: str) -> str:
    folded = _COMBINING.sub("", text.replace("\0", "").casefold().translate(_ACCENTS))
    return re.sub(r"\s+", " ", folded)


def contains_demand(path: str, text: str, data: Optional[bytes], omitted: List[str]) -> bool:
    """A text file with a demand in any passage, or a file of another kind that is a note as a whole: a short
    text (`text`, or the file itself if nothing was taken out of it) that also says where to pay or to answer."""
    note = not path.rstrip(". ").lower().endswith(".txt")
    if note:
        if not text and data and len(data) <= 4 * _SHORT and (b"\0" not in data or data.startswith(_MARKS)):
            text = _decoded(data)
        if not text or len(text) > _SHORT:
            return False
    else:
        if data is None:
            with open(path, "rb") as stream:
                data = stream.read(MAX_NOTE_BYTES + 1)
        if len(data) > MAX_NOTE_BYTES:
            omitted.append("ransom note text beyond the inspection limit")
            data = data[:MAX_NOTE_BYTES]
        text = _decoded(data)
    normal = _normal(text)
    return (any(_demand(normal[i:i+_WINDOW]) for i in range(0, len(normal), _WINDOW // 2))
            and (not note or _answer(text, normal)))
