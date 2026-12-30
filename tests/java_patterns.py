"""Symbolic Java packages for the ways in which a package can act without a connected path.

Names of platform methods only: dummy descriptors, no usable operand stack, no real data and no
address that exists. Nothing here is ever given to a Java runtime.
"""
from tests.java_records import EXEC, LOAD, ROOT, TEXT, VALUE, WALK, WRITE, Record, packed

_ONE = f"({VALUE}){VALUE}"
START = ("java/lang/ProcessBuilder", "start")
RESOURCE = ("java/lang/Class", "getResourceAsStream")
COPY = ("java/nio/file/Files", "copy")
LIBRARY = ("java/lang/System", "load")
NAMED = ("java/lang/Class", "forName")
INVOKE = ("java/lang/reflect/Method", "invoke")
LIST = ("java/io/File", "listFiles")
READ = ("java/nio/file/Files", "readAllBytes")
RECEIVE = ("java/net/Socket", "getInputStream")
SEND = ("java/net/Socket", "getOutputStream")

# Each action by itself is ordinary. The first text is a label, never a command or an address that exists.
PATTERNS = {
    "computed command": ("part", [("java/lang/StringBuilder", "append"), EXEC]),
    "embedded program": ("data/item", [RESOURCE, COPY, START]),
    "embedded library": ("data/item", [RESOURCE, COPY, LIBRARY]),
    "hidden classes": ("data/item", [RESOURCE, ("javax/crypto/Cipher", "doFinal"), LOAD]),
    "remote classes": ("https://example.invalid/", [("java/net/URLClassLoader", "<init>"), INVOKE]),
    "computed names": ("part", [NAMED, ("java/lang/Class", "getMethod"), INVOKE]),
    "method handles": ("part", [("java/lang/invoke/MethodHandles$Lookup", "findStatic"),
                                ("java/lang/invoke/MethodHandle", "invokeWithArguments")]),
    "built object": ("part", [NAMED, ("java/lang/reflect/Constructor", "newInstance")]),
    "script": ("part", [("javax/script/ScriptEngineManager", "getEngineByName"), ("javax/script/ScriptEngine", "eval")]),
    "directory lookup": ("part", [("javax/naming/InitialContext", "lookup")]),
    "received object": ("part", [RECEIVE, ("java/io/ObjectInputStream", "<init>"),
                                 ("java/io/ObjectInputStream", "readObject")]),
    "bean call": ("part", [("java/beans/Statement", "<init>"), ("java/beans/Statement", "execute")]),
    "received program": ("item", [RECEIVE, ("java/io/FileOutputStream", "write"), EXEC]),
    "channel program": ("item", [("java/net/URL", "openConnection"),
                                 ("java/nio/channels/FileChannel", "transferFrom"), START]),
    "own encryption": ("folder", [LIST, READ, WRITE, ("java/io/File", "delete")]),
    "changed in place": ("folder", [LIST, ("java/io/RandomAccessFile", "write")]),
    "deleted files": ("folder", [WALK, ("java/nio/file/Files", "delete")]),
    "collected files": ("folder", [LIST, READ, SEND, ("java/io/OutputStream", "write")]),
    "screen copy": ("part", [("java/awt/Robot", "createScreenCapture"), ("javax/imageio/ImageIO", "write"), SEND]),
    "clipboard": ("part", [("java/awt/Toolkit", "getSystemClipboard"), ("java/awt/datatransfer/Clipboard", "getContents"),
                           ("java/awt/datatransfer/Clipboard", "setContents")]),
    "startup entry": ("/autostart/item", [WRITE]),
    "settings": ("part", [("java/util/prefs/Preferences", "put")]),
}
ROUTES = ("together", "spread")


def pattern(name, route="together", *, runnable=True, extras=None):
    """All actions in one method, or each in a class of its own that calls the next one."""
    label, symbols = PATTERNS[name]
    root = Record()
    code = root.string(label)
    if route == "together":
        for symbol in symbols:
            code += root.call(*symbol, _ONE)
        records = []
    else:
        records = [Record(f"part/Step{i}") for i in range(len(symbols))]
        for i, (record, symbol) in enumerate(zip(records, symbols)):
            body = record.call(*symbol, _ONE)
            if i + 1 < len(symbols):
                body += record.call(f"part/Step{i + 1}", "handle", _ONE)
            record.method("handle", body, _ONE)
        code += root.call("part/Step0", "handle", _ONE)
    code += b"\x57"
    if runnable:
        root.main(code)
    else:                       # what another program calls when it loads the package
        root.method("handle", code, f"({TEXT})V")
    return packed(root, *records, extras=extras, main=ROOT if runnable else "")
