"""Data-linked symbolic controls. Deliberately invalid JVM descriptors and zero stack space.

Only strings and class records are generated. They are never passed to a
compiler, interpreter, shell, class loader, or system API. The only host
is reserved, the only content is a placeholder and no key is supplied.
"""
from tests.java_records import CIPHER, EXEC, LOAD, MOVE, OTHER, TEXT, URL, VALUE, WALK, WRITE, Record, packed

KINDS = ("download and launch", "decoded code loading", "bulk encryption", "hidden shell", "persistence")
_ONE = f"({VALUE}){VALUE}"
_TWO = f"({VALUE}{VALUE}){VALUE}"
_DROP = b"\x57"


def _literal(item, label, split):
    if not split:
        return item.string(label)
    pivot = len(label) // 2
    return (item.string(label[:pivot]) + item.string(label[pivot:])
            + item.call("java/lang/String", "concat", f"({TEXT}){TEXT}", 182))


def _cipher(rec, mode):
    return (rec.call("javax/crypto/Cipher", "getInstance", f"(){VALUE}") + b"\x59" + bytes([mode + 3])
            + rec.call("javax/crypto/Cipher", "init", "(I)V", 182))


def _description(record, kind, split):
    if kind == "download and launch":
        src = _literal(record, "https://example.invalid/empty", split) + record.call(*URL, _ONE)
        copy = record.string("item.inert") + record.call("java/nio/file/Files", "copy", _TWO) + _DROP
        return src + copy + record.string("item.inert") + record.call(*EXEC, _ONE) + _DROP
    if kind == "decoded code loading":
        decoded = _cipher(record, 2) + _literal(record, "no bytes", split) + record.call(*CIPHER, _ONE, 182)
        return decoded + record.call(*LOAD, _ONE) + _DROP
    if kind == "bulk encryption":
        folder = _literal(record, "collection.inert", split) + record.call(*WALK, _ONE)
        entry = record.call("java/util/Iterator", "next", f"(){VALUE}", 185) + b"\x4c"
        read = b"\x2b" + record.call("java/nio/file/Files", "readAllBytes", _ONE)
        change = record.string("out.inert") + _cipher(record, 1) + read + record.call(*CIPHER, _ONE, 182)
        return (folder + entry + change + record.call(*WRITE, _TWO) + _DROP
                + b"\x2b" + record.string("next.inert") + record.call(*MOVE, _TWO) + _DROP)
    if kind == "hidden shell":
        return _literal(record, "pwsh -EncodedCommand <empty>", split) + record.call(*EXEC, _ONE) + _DROP
    assert kind == "persistence"
    target = _literal(record, "inert:/autostart/demo.inert", split)
    return target + record.string("unused") + record.call(*WRITE, _TWO) + _DROP


def chain(kind, route, count=48):
    root = Record()
    if route == "nested":
        return packed(root.main(b""), extras={"lib/other.jar": chain(kind, "direct")})
    if route == "padded":
        filler = [Record(f"example/Note{i}").main(b"") for i in range(count)]
        return packed(*filler, root.main(_description(root, kind, False)))
    if route == "initializer":
        root.method("<clinit>", _description(root, kind, False), flags=8)
        return packed(root.main(b""))
    if route == "thread":
        worker = Record(OTHER, interfaces=("java/lang/Runnable",))
        worker.method("run", _description(worker, kind, False), flags=1)
        return packed(root.main(root.call("java/lang/Thread", "start", op=182)), worker)
    if route in ("helper", "reflection"):
        worker = Record(OTHER)
        worker.method("part", _description(worker, kind, False))
        if route == "reflection":
            return packed(root.main(root.call("java/lang/reflect/Method", "invoke")), worker)
        return packed(root.main(root.call(OTHER, "part")), worker)
    assert route in ("direct", "split")
    return packed(root.main(_description(root, kind, route == "split")))
