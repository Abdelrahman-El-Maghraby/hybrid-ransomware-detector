"""Non-executable class records for static inspection tests.

These are symbolic probes, never given to a Java runtime. Methods that
describe actions have neither a usable operand stack nor real API
signatures. Values are dummy labels. No instruction is executed.
"""
import io
import struct
import zipfile


def u2(n):
    return struct.pack(">H", n)


def sized(raw):
    return struct.pack(">I", len(raw)) + raw


MAIN = "([Ljava/lang/String;)V"
VOID = "()V"
TEXT = "Ljava/lang/String;"
VALUE = "Ljava/lang/Object;"
ROOT = "demo/Example"
OTHER = "logic/Worker"


class Record:
    def __init__(self, name=ROOT, parent="java/lang/Object", interfaces=()):
        self.pool = []
        self.name = name
        self.this = self.cls(name)
        self.base = self.cls(parent)
        self.interfaces = [self.cls(x) for x in interfaces]
        self.methods = []
        self.attrs = []

    def entry(self, tag, value):
        self.pool.append(bytes([tag]) + value)
        return u2(len(self.pool))

    def text(self, s):
        raw = s.encode("ascii")
        return self.entry(1, u2(len(raw)) + raw)

    def cls(self, name):
        return self.entry(7, self.text(name))

    def string(self, text):
        return b"\x13" + self.entry(8, self.text(text))  # ldc_w

    def member(self, owner, name, desc=VOID, tag=10):
        return self.entry(tag, self.cls(owner) + self.entry(12, self.text(name) + self.text(desc)))

    def call(self, owner, name, desc=VOID, op=184):
        return bytes([op]) + self.member(owner, name, desc, 11 if op == 185 else 10) + (b"\1\0" if op == 185 else b"")

    def callback(self, owner, name):
        bootstrap = self.entry(15, b"\x06" + self.member("java/lang/invoke/LambdaMetafactory", "metafactory"))
        target = self.entry(15, b"\x06" + self.member(owner, name))
        method_type = self.entry(16, self.text(VOID))
        data = u2(1) + bootstrap + u2(3) + method_type + target + method_type
        self.attrs.append(self.text("BootstrapMethods") + sized(data))
        pair = self.entry(12, self.text("run") + self.text("()Ljava/lang/Runnable;"))
        return b"\xba" + self.entry(18, u2(0) + pair) + b"\0\0"

    def method(self, name, code, desc=VOID, flags=9, stack=0, slots=1):
        body = u2(stack) + u2(slots) + sized(code + b"\xb1") + u2(0) + u2(0)
        attr = self.text("Code") + sized(body)
        self.methods.append(u2(flags) + self.text(name) + self.text(desc) + u2(1) + attr)

    def main(self, code, **options):
        self.method("main", code, MAIN, **options)
        return self

    def raw(self):
        return (bytes.fromhex("cafebabe00000034") + u2(1 + len(self.pool)) + b"".join(self.pool)
                + u2(33) + self.this + self.base + u2(len(self.interfaces)) + b"".join(self.interfaces)
                + u2(0) + u2(len(self.methods)) + b"".join(self.methods) + u2(len(self.attrs)) + b"".join(self.attrs))


def packed(*records, extras=None, main=ROOT):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        if main:
            manifest = f"Manifest-Version: 1.0\r\nMain-Class: {main.replace('/', '.')}\r\n\r\n"
            archive.writestr("META-INF/MANIFEST.MF", manifest)
        for record in records:
            archive.writestr(record.name + ".class", record.raw())
        for path, raw in (extras or {}).items():
            archive.writestr(path, raw)
    return data.getvalue()


# Deliberately symbolic combinations. In particular, a token describing a
# shell option contains no corresponding command or encoded content.
URL = ("java/net/URL", "openStream")
WRITE = ("java/nio/file/Files", "write")
EXEC = ("java/lang/Runtime", "exec")
CIPHER = ("javax/crypto/Cipher", "doFinal")
LOAD = ("java/lang/ClassLoader", "defineClass")
WALK = ("java/nio/file/Files", "walk")
MOVE = ("java/nio/file/Files", "move")
PREF = ("java/util/prefs/Preferences", "put")
COMBINATIONS = {
    "transfer": ("https://example.invalid/inert", (URL, WRITE, EXEC)),
    "decoder": ("inert:data", (CIPHER, LOAD)),
    "tree": ("inert:collection", (WALK, CIPHER, WRITE, MOVE)),
    "options": ("powershell -EncodedCommand <no-content>", (EXEC,)),
    "startup": ("inert:settings", (PREF,)),
}
ROUTES = ("direct", "reflection", "split", "nested", "helper", "initializer", "thread", "padded")


def probe(combination, route, padding=48):
    label, symbols = COMBINATIONS[combination]
    root = Record()
    class_body = root
    if route in ("helper", "thread"):
        class_body = Record(OTHER, interfaces=("java/lang/Runnable",) if route == "thread" else ())
    if route == "nested":
        inside = probe(combination, "direct")
        return packed(root.main(b""), extras={"lib/inside.jar": inside})
    if route == "reflection":
        for symbol in symbols:
            root.member(*symbol)
        return packed(root.main(root.string(label) + root.call("java/lang/reflect/Method", "invoke")))
    if route == "split":
        mid = len(label) // 2
        code = (root.string(label[:mid]) + root.string(label[mid:])
                + root.call("java/lang/String", "concat", f"({TEXT}){TEXT}", 182))
    else:
        code = class_body.string(label)
    for symbol in symbols:
        code += class_body.call(*symbol, f"({VALUE}){VALUE}")
    code += b"\x57"
    if route == "thread":
        class_body.method("run", code, flags=1)
        return packed(root.main(root.call("java/lang/Thread", "start", op=182)), class_body)
    if route == "helper":
        class_body.method("handle", code)
        return packed(root.main(root.call(OTHER, "handle")), class_body)
    if route == "initializer":
        root.method("<clinit>", code, flags=8)
        return packed(root.main(b""))
    if route == "padded":
        filler = [Record(f"ordinary/Helper{i}").main(b"") for i in range(padding)]
        return packed(*filler, root.main(code))
    return packed(root.main(code))
