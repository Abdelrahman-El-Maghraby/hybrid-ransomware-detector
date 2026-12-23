"""The macro check reads the code, not only its words (CR-58), and what it does unasked (CR-59).

Microsoft's own Excel add-ins (Solver, Analysis ToolPak) were `Critical`, and so was nearly every
macro that starts by itself and says "run" in a remark or keeps a list of names. The examples are
in `macro_examples.py`; none of them does harm, and none is ever run."""

import tracemalloc

import pytest

from detectors import macro_analysis, macro_code, macro_deeds
from tests.macro_examples import ATTACKS, ORDINARY
from tests.test_scanner_integration import _config, _indicators
from tests.vba_builder import office_file, project

pytestmark = pytest.mark.skipif(not macro_analysis.OLEVBA_AVAILABLE, reason="oletools is not installed")

# Offices do these too: a workbook saved to where Excel starts, one fetched from a server, a
# report that mails itself. They are worth a look when nobody asked for them.
ONLY_SUSPICIOUS = {"excel4_library_beside_a_decoy", "opens_a_remote_workbook",
                   "saves_itself_to_start", "types_into_the_start_menu",
                   "deletes_a_document", "deletes_a_document_by_its_name", "deletes_itself",
                   "copies_documents_to_a_server", "copies_a_folder_to_a_server",
                   "mails_itself_to_one_address", "mails_itself_later", "mails_from_its_window"}


def analysed(tmp_path, source, name="Module1", suffix=".xlsm"):
    path = tmp_path / ("a" + suffix)
    path.write_bytes(office_file({name: source}, "word" if suffix == ".docm" else "xl"))
    return macro_analysis.MacroAnalyzer().analyze_file(str(path))


def words(source, *forms):
    return macro_code.read(source, forms).text


# ----------------------------------------------------------- whole macros

@pytest.mark.parametrize("name", ORDINARY)
def test_a_macro_of_every_day_is_no_finding(tmp_path, name):
    r = analysed(tmp_path, ORDINARY[name])
    assert r.has_macros and not r.error
    assert r.critical == [] and not r.vba_stomping
    # Below `Medium`: it may start by itself, or hold one odd word, but not both.
    assert not (r.autoexec and r.suspicious)


@pytest.mark.parametrize("name", ATTACKS)
def test_an_attack_is_found(tmp_path, name):
    r = analysed(tmp_path, ATTACKS[name])
    assert r.autoexec and r.suspicious
    assert bool(r.critical) is (name not in ONLY_SUSPICIOUS)


@pytest.mark.parametrize("name", sorted(ONLY_SUSPICIOUS - {"excel4_library_beside_a_decoy", "mails_from_its_window",
                                                           "opens_a_remote_workbook", "saves_itself_to_start",
                                                           "types_into_the_start_menu"}))
def test_the_same_by_a_button_is_no_finding(tmp_path, name):
    source = ATTACKS[name].replace("Workbook_Open", "Go").replace("Document_Open", "Go")
    r = analysed(tmp_path, source)
    assert (r.autoexec, r.suspicious, r.critical) == ([], [], [])


def test_the_verdict_of_a_whole_file(tmp_path):
    from RansomwareScanner import RansomwareScanner
    scanner = RansomwareScanner(_config(tmp_path))
    for name, source, verdict in (("orders.xlsm", ORDINARY["words_in_comments"], "Low"),
                                  ("report.xlsm", ORDINARY["format_report"], "Clean"),
                                  ("mail.xlsm", ATTACKS["mails_itself_to_one_address"], "Medium"),
                                  ("invoice.xlsm", ATTACKS["encrypts_without_objects"], "Critical")):
        path = tmp_path / name
        path.write_bytes(office_file({"ThisWorkbook": source}))
        r = scanner.scan_file(str(path))
        assert (r["verdict"], r["scan_status"]) == (verdict, "complete"), (name, _indicators(r))


# ----------------------------------------------------------- what is code, and what is not

@pytest.mark.parametrize("source, left", [
    ("x = 1 ' run it", "x = 1 "),
    ("Rem run it\nx = 1", "\nx = 1"),
    ("  rem\tshell\r\nx = 1", "\r\nx = 1"),
    ("Remove = 1", "Remove = 1"),
    ("x = \"it's\": y = 2 ' z", "x = \"it's\": y = 2 "),
    ("x = \"a \"\"b\"\" 'c\" ' d", "x = \"a \"\"b\"\" 'c\" "),
    ("x = ['Sheet 1'!A1] ' d", "x = ['Sheet 1'!A1] "),
    ("x = \"open\nShell y ' z", "x = \"open\nShell y "),
    ("' one _\nShell y", "\nShell y"),
    ("' one\x0bShell y", "\x0bShell y"),
    ("' one" + chr(0x2028) + "Shell y", chr(0x2028) + "Shell y"),
    ("Attribute VB_Name = \"Shell\"\nx = 1", "\nx = 1"),
    ("Attribute VB_Name = \"a\": Shell y", ": Shell y"),
])
def test_only_remarks_and_the_name_of_the_module_are_left_out(source, left):
    assert words(source) == left


@pytest.mark.parametrize("source", [
    "Sub Run()\nRun\nEnd Sub", "Application.Run \"Main\"", "MsgBox \"Run the report\"",
    "MsgBox \"Shell Oil\"", "Dim Shell As String", "Shell = 5", "If Shell Then x = 1",
    "Sub DoIt()\nEnd Sub", "x = \"exec\"", "Application.Visible = True"])
def test_a_word_that_starts_nothing_is_left_out(source):
    low = words(source).lower()
    assert not {"run", "shell", "exec", "doit", "application.visible"} & set(low.replace("(", " ").split())


@pytest.mark.parametrize("source, word", [
    ("s.Run \"a\"", ".Run"), ("With s\n.Run \"a\"\nEnd With", ".Run"), ("s. _\n Run \"a\"", ".Run"),
    ("Shell \"a\"", "Shell"), ("x = Shell(y, 0)", "Shell"), ("VBA.Shell y", "Shell"),
    ("Shell Chr(99) & y", "Shell"), ("[Shell] \"a\"", "Shell"), ("Shell _\n \"a\"", "Shell"),
    ("x = \"WScr\" & \"ipt.Shell\"", "WScript.Shell"),
    ("x = \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\"", "\\Run"),
    ("CallByName s, \"Run\", 1", "Run"), ("ExecuteExcel4Macro \"EXEC(\"\"a\"\")\"", "EXEC("),
    ("ExecuteExcel4Macro Range(\"A1\").Value", "ExecuteExcel4Macro"),
    ("Application.Visible = False", "Application.Visible"),
    # The own macro, but of something else: another object, a document from the internet.
    ("Dim Application As New WshShell\nApplication.Run y", ".Run"),
    ("Set Application = z\nApplication.Run y", ".Run"),
    ("Workbooks.Open \"http://a.example/b\"\nApplication.Run y", ".Run"),
    ("Workbooks.Open \"\\\\a.example@80\\b\"\nApplication.Run y", ".Run")])
def test_a_word_that_starts_something_stays(source, word):
    assert word in words(source)


@pytest.mark.parametrize("source", [
    "Set s = CreateObject(\"WScript.Shell\")\ns.CreateShortcut(x).Save",
    "Set s = CreateObject(\"WScript.Shell\")\nx = s.SpecialFolders(1)\nWith s\n.Exec y\nEnd With",
    "Set s = CreateObject(\"WScript.Shell\")\nx = s.SpecialFolders(1)\nSet t = s",
    "Begin CreateObject(\"WScript.Shell\")", "Set s = CreateObject(\"Some.Class\")",
    "Set s = CreateObject(x)", "Set s = CreateObject(\"Scripting.\" & x)",
    "Set s = CreateObject(\"ADODB.Stream\")",
    "Set f = CreateObject(\"Scripting.FileSystemObject\")\nf.DeleteFolder x",
    "Set d = CreateObject(\"MSXML2.DOMDocument.6.0\")\nx = d.nodeTypedValue",
    "Set w = CreateObject(\"Word.Application\")\nw.AutomationSecurity = 1"])
def test_an_object_that_is_not_judged_harmless_counts(source):
    assert "CreateObject" in words(source)


@pytest.mark.parametrize("formula, plain", [
    ("\"SHOW.TOOLBAR(\"\"Ribbon\"\",False)\"", True), ("\"GET.DOCUMENT(50)\"", True), ("f", True),
    ("(\"GET.DEF(\" & x & \")\")", True), ("\"'C:\\a (1)\\[b.xlsx]c'!R1C1\"", True),
    ("\"COUNTA(EXEC(\"\"a\"\"))\"", False), ("\"'a'!A1+CALL(\"\"a\"\")\"", False),
    ("\"'\\\\server\\[b.xlsx]c'!R1C1\"", False), ("\"GET.WORKSPACE(1)\"", False),
    ("\"REGISTER.ID(\" & x", False), ("g", False), ("h", False), ("Range(\"A1\")", False)])
def test_an_excel_4_formula_that_only_shows_something(formula, plain):
    given = "f = \"UNREGISTER(\" & x\ng = \"COUNTA(\"\ng = y\n"
    assert ("ExecuteExcel4Macro" in words(f"{given}ExecuteExcel4Macro {formula}")) is not plain


def test_the_library_of_an_add_in_that_came_with_excel():
    call = "ExecuteExcel4Macro \"REGISTER.ID(\" & x"
    assert "ExecuteExcel4Macro" not in words(f"x = Application.LibraryPath\n{call}")
    assert "ExecuteExcel4Macro" in words(f"x = Application.LibraryPath\ny = Environ(\"TEMP\")\n{call}")


@pytest.mark.parametrize("source, telling", [
    ("Workbooks.Open \"http://a.example/b.xls\"", "open"), ("Workbooks.Open \"https://10.0.0.1/b\"", "open"),
    ("Workbooks.Open \"https://a.example/b.xlsx\"", ""), ("SendKeys \"^{ESC}\"", "sendkeys"),
    ("SendKeys \"{ENTER}\"", ""), ("x = Application.StartupPath", "activeworkbook.saveas"),
    ("Kill \"C:\\a.txt\"", ""), ("Kill \"C:\\*.txt\"", "kill"), ("x = y Xor z", ""),
    ("x = Asc(y) Xor z", "xor")])
def test_a_word_of_every_day_that_does_tell_something(source, telling):
    assert macro_code.EVERYDAY - macro_code.read(source).everyday == ({telling} if telling else set())


# ----------------------------------------------------------- signs that olevba has no word for

@pytest.mark.parametrize("source, signs", [
    ('Open "a.exe" For Output As #1', ("writes a .exe file",)),
    ('Open "a.exe" For Input As #1', ()),
    ('f = "a.exe"\nOpen f For Output As #1', ("writes a .exe file",)),
    ('f = "a.exe"\nOpen "b.txt" For Append As #1', ()),
    ('Const e As String = ".js"\nn = "a" & e\nf(0) = p & n\nOpen f(0) For Output As #1', ("writes a .js file",)),
    ('Sub Keep(n, d)\nOpen n For Output As #1\nEnd Sub\nSub a()\nKeep "a.hta", d\nEnd Sub', ("writes a .hta file",)),
    ('Function Place()\nPlace = "a.vbs"\nEnd Function\ns.SaveToFile Place(), 2', ("writes a .vbs file",)),
    ('x = 1: f = "a.js"\nOpen f For Output As #1', ("writes a .js file",)),
    ('If x Then Name p As "a.exe"', ("writes a .exe file",)),
    ('Name = "a.exe"', ()),
    ('Sub a()\nNote "a.exe"\nEnd Sub\nSub Note(ByVal t As String)\nOpen "b.txt" For Append As #1\nEnd Sub', ()),
    ('f = "a.exe"\nActiveWorkbook.SaveAs "b.xlsx"', ()),
    ('ThisWorkbook.FollowHyperlink "https://a.example/b.exe"', ("opens a .exe file",)),
    ('f = "a.exe"\nThisWorkbook.FollowHyperlink "https://a.example/b.html"', ()),
    ('Application.RegisterXLL Environ("TEMP") & "\\a.dat"', ("loads a library",)),
    ('p = "https://a.example/"\nApplication.RegisterXLL p & "a.xll"', ("loads a library",)),
    ('p = "https://a.example/"\nApplication.RegisterXLL ThisWorkbook.Path & "\\a.xll"', ()),
    ('x = "a.exe": Open "b.txt" For Output As #1', ()),
    ('f = "a" & Chr$(46) & "js"\nOpen f For Output As #1', ("writes a .js file",)),
    ('f = "He said ""a.exe"""\nOpen "b" & Chr(46) & "txt" For Output As #1\nPrint #1, f', ()),
    ('MsgBox "x" & Chr(10) & "Name a As b.exe"', ()),
    ('FileCopy p, "\\\\203.0.113.5\\a\\b.txt"', ("uses a file server on the internet",)),
    ('FileCopy p, "\\\\192.168.1.5\\a\\b.txt"', ()), ('FileCopy p, "\\\\server\\a\\b.txt"', ()),
    ('Kill "C:\\Windows\\System32\\a.dll"', ("deletes a file of Windows",)),
    ('Kill Environ("SystemRoot") & "\\Temp\\a.txt"', ()),
    ('x = "cmd"\ny = "a|b"', ()), ('Range("A1").Formula = "=cmd|\'/c a\'!A1"', ("DDE command",)),
    ('Application.DDEInitiate "cmd", "/c a"', ("DDE command",)),
])
def test_a_sign_belongs_to_what_the_statement_uses(source, signs):
    assert macro_code.read(source).signs == signs


# ----------------------------------------------------------- what a macro does without asking

DOCUMENT = 'Environ("USERPROFILE") & "\\Documents\\a.docx"'
OUTLOOK = 'Set m = CreateObject("Outlook.Application").CreateItem(0)\nm.Attachments.Add ThisWorkbook.FullName\n'


@pytest.mark.parametrize("body, doubts", [
    (f"Kill {DOCUMENT}", (macro_deeds.THEIRS,)),
    ('Kill Environ("USERPROFILE") & "\\AppData\\Local\\a.txt"', ()),
    ('Kill "C:\\Reports\\a.txt"', ()),
    (f"fso.DeleteFile ({DOCUMENT}), True", (macro_deeds.THEIRS,)),
    (f"fso.GetFile({DOCUMENT}).Delete", (macro_deeds.THEIRS,)),
    (f"x = fso.GetFile({DOCUMENT}).Size", ()),
    (f"Kill {DOCUMENT}\nActiveWorkbook.SaveAs {DOCUMENT}", ()),
    (f"p = {DOCUMENT}\nIf Dir(p) <> \"\" Then Kill p\nOpen p For Output As #1", ()),
    (f"p = {DOCUMENT}\nOpen p For Input As #1\nKill p", (macro_deeds.THEIRS,)),
    (f"If MsgBox(\"Sure?\", vbYesNo) = vbYes Then Kill {DOCUMENT}", ()),
    ("Kill ThisWorkbook.FullName", (macro_deeds.ITSELF,)),
    ("Kill ThisWorkbook.Path & \"\\\" & ThisWorkbook.Name", (macro_deeds.ITSELF,)),
    ("With ThisWorkbook\n.ChangeFileAccess xlReadOnly\nKill .FullName\nEnd With", (macro_deeds.ITSELF,)),
    ("Set b = ThisWorkbook\nKill b.FullName", (macro_deeds.ITSELF,)),
    ("Kill ThisWorkbook.FullName & \".bak\"", ()),
    ("Kill ThisWorkbook.Path & \"\\a.csv\"", ()),
    ("p = ThisWorkbook.FullName\nThisWorkbook.SaveAs q\nKill p", ()),            # it has another name now
    (f'FileCopy {DOCUMENT}, "\\\\server\\a\\"', (macro_deeds.AWAY,)),
    (f'Name {DOCUMENT} As "\\\\server\\a\\b.docx"', (macro_deeds.AWAY,)),
    (f'fso.GetFile({DOCUMENT}).Copy "\\\\server\\a\\"', (macro_deeds.AWAY,)),
    (f'fso.CopyFile("\\\\server\\a\\b.docx", {DOCUMENT})', ()),
    ('FileCopy Environ("TEMP") & "\\a.pdf", "\\\\server\\a\\"', ()),
    (f'p = {DOCUMENT}\nActiveSheet.ExportAsFixedFormat 0, p\nFileCopy p, "\\\\server\\a\\"', ()),
    ('ThisWorkbook.SaveCopyAs "\\\\server\\a\\b.xlsm"', ()),
    ('Range("A1").Copy Destination:=Range("B1")', ()),
    (OUTLOOK + "m.Send", (macro_deeds.MAILED,)), (OUTLOOK + "m.Display", ()), (OUTLOOK + "m.Display\nm.Send", ()),
    ('Set m = CreateObject("Outlook.Application").CreateItem(0)\nm.Send', ()),
    ('ThisWorkbook.SendMail "a@b.example"', (macro_deeds.MAILED,)), ("ActiveDocument.SendMail", ()),
    ("ActiveSheet.MailEnvelope.Item.Send", (macro_deeds.MAILED,)),
])
def test_what_a_macro_does_without_asking(body, doubts):
    assert macro_code.read(f"Sub Go()\n{body}\nEnd Sub").doubts == ({"go": doubts} if doubts else {})


@pytest.mark.parametrize("start, found", [
    ("Later", True), ("Call Later", True), ("Middle", True), ('Application.OnTime Now, "Later"', True),
    ("Application.Run \"'\" & ThisWorkbook.Name & \"'!Later\"", True), ("UserForm1.Show", True),
    ('Range("A1").Value = 1', False), ('Button1.OnAction = "Later"', False), ('x = "Later"', False)])
def test_a_deed_counts_for_the_procedure_that_starts_it(start, found):
    source = (f"Private Sub Workbook_Open()\n{start}\nEnd Sub\nSub Middle()\nLater\nEnd Sub\n"
              f"Sub Later()\nKill {DOCUMENT}\nEnd Sub\nPrivate Sub UserForm_Initialize()\nLater\nEnd Sub")
    assert ("workbook_open" in macro_code.read(source).doubts) is found


@pytest.mark.parametrize("call, parts", [
    (" a, b", ["a", "b"]), ("(a, b)", ["a", "b"]), (" (a), (b)", ["(a)", "(b)"]), (" f(a, 1), b", ["f(a, 1)", "b"]),
    (" a as b", ["a", "b"]), (" a for output as #1", ["a", "output", "#1"]), (" x:=a, y:=b", ["a", "b"]),
    ("", [""]), (" ))((", ["))(("])])
def test_the_arguments_of_a_call(call, parts):
    assert macro_deeds.arguments(call) == parts


# ----------------------------------------------------------- where words can hide

def test_a_command_in_a_window_of_the_macro(tmp_path):
    assert "powershell" in words("x = 1", "powershell -w hidden")
    assert "Run" not in words("x = 1", "Run the report")
    assert macro_code.read("Open p For Binary As #1", ["%TEMP%\\a.exe"]).signs == ("writes a .exe file",)


@pytest.mark.parametrize("hidden, seen", [
    ("\"" + b"Shell Environ ".hex() + "\"", ["Environ", "Shell"]), ("\"RED \" & \"00FF00\"", [])])
def test_a_word_of_every_day_counts_where_it_was_hidden(tmp_path, hidden, seen):
    r = analysed(tmp_path, f"Sub a()\nx = {hidden}\nEnd Sub")
    assert sorted(r.suspicious) == seen


def test_the_lines_of_an_excel_4_macro_are_no_remarks():
    class Parser:
        vba_code_all_modules = None

        def extract_all_macros(self):
            return [("a.xls", "VBA/Module1", "Module1.bas", "' run\nx = 1"),
                    ("xlm_macro", "xlm_macro", "xlm_macro.txt", "' CELL:A1 , FullEvaluation , EXEC(\"a\")")]

        def extract_form_strings(self):
            return []

        def analyze_macros(self):
            code = self.vba_code_all_modules
            return [("Suspicious", word, "") for word in ("run", "EXEC") if word in code]

        def extract_pcode(self):
            return ""

    r = macro_analysis.MacroAnalyzer()._vba_result(Parser(), "a.xls", [])
    assert r.critical == ["EXEC"]


# ----------------------------------------------------------- what starts by itself

@pytest.mark.parametrize("trigger, event", [
    ("cmdCancel_Click", True), ("Worksheet_Change", True), ("UserForm_Resize", True),
    ("Workbook_Open", False), ("Document_Close", False), ("AutoOpen", False), ("Auto_Ope", False),
    ("Worksheet_Calculate", False), ("InkPicture1_Painted", False), ("Workbook_Activate", False)])
def test_a_click_is_no_start(trigger, event):
    assert macro_code.by_event(trigger) is event


def test_a_click_that_starts_a_program_is_still_named(tmp_path):
    r = analysed(tmp_path, "Private Sub cmdOk_Click()\nShell \"a.exe\"\nEnd Sub")
    assert (r.autoexec, r.critical) == (["cmdOk_Click"], ["Shell"])


@pytest.mark.parametrize("suffix, source, starts, critical", [
    (".xlam", "Sub Auto_Open()\nx = 1\nEnd Sub", [], []), (".xla", "Sub Auto_Open()\nx = 1\nEnd Sub", [], []),
    (".xlsm", "Sub Auto_Open()\nx = 1\nEnd Sub", ["Auto_Open"], []),
    (".xlam", "Sub Auto_Open()\nShell y\nEnd Sub", ["Auto_Open"], ["Shell"]),
    (".xlam", 'Sub Auto_Open()\nThisWorkbook.SendMail "a@b.example"\nEnd Sub', ["Auto_Open"], [])])
def test_an_add_in_is_there_to_start_by_itself(tmp_path, suffix, source, starts, critical):
    r = analysed(tmp_path, source, suffix=suffix)
    assert (r.autoexec, r.critical) == (starts, critical)


# ----------------------------------------------------------- compiled code and its source

SOURCE = '''Sub Workbook_Open()
    Dim total As Long
    ' Shell "a.exe"
    total = Range("A1").Value
    MsgBox "Total: ""net""" & total
End Sub
'''
COMPILED = '''VBA/Module1 - 1234 bytes
Line #0:
\tFuncDefn (Sub Workbook_Open())
Line #3:
\tLitStr 0x0002 "A1"
\tArgsLd Range 0x0001
\tMemLd Value
\tSt total
Line #4:
\tLitStr 0x000C "Total: "net""
\tLd total
\tLd id_FFFF
\tConcat
\tArgsCall MsgBox 0x0001
'''


@pytest.mark.parametrize("added, found", [
    ("", False),
    ("\tLd Module1\n", False),                              # Solver: one odd name
    ("\tArgsCall (Call) READYFORMACROS 0x0000\n", False),
    ("\tLitStr 0x0005 \"a.exe\"\n", True),                  # only a remark of the source has it
    ("\tArgsCall Shell 0x0002\n", True),
    ("\tArgsLd CreateObject 0x0001\n", True),
    ("\tLd one\n\tLd two\n\tLd three\n", False),
    ("\tLd one\n\tLd two\n\tLd three\n\tLd four\n", True),     # most of the names are missing
])
def test_the_compiled_macro_does_something_else(added, found):
    assert macro_code.stomped(COMPILED + added, SOURCE) is found


def test_no_compiled_half_is_no_finding():
    assert not macro_code.stomped("", SOURCE)
    assert not macro_code.stomped("Error: unpack_from requires a buffer of at least 32 bytes\n", SOURCE)
    assert macro_code.stomped(COMPILED, "")                 # and a source that was taken out is one


@pytest.mark.parametrize("suffix", sorted(macro_analysis.MacroAnalyzer.SUPPORTED_EXTS))
def test_a_macro_is_read_in_every_kind_of_office_file(tmp_path, suffix):
    """The old add-ins and templates (.xla, .xlt, .pot, .pps) were called clean without a look."""
    path = tmp_path / ("a" + suffix)
    source = {"Module1": "Sub Auto_Open()\nShell y\nEnd Sub"}
    path.write_bytes(project(source) if len(suffix) == 4 else office_file(source))
    r = macro_analysis.MacroAnalyzer().analyze_file(str(path))
    assert (r.autoexec, r.critical) == (["Auto_Open"], ["Shell"])


@pytest.mark.parametrize("statement, text", [("RegisterXLL a1", "TEMP\\y"), ("Open a1 For Output", "y.exe")])
def test_a_long_chain_of_names_takes_no_memory(statement, text):
    """Each name holds what all the names before it hold: texts themselves took 1.3 GB here."""
    chain = "".join(f'a{i} = a{i + 1} & "x{i}\\{text}"\n' for i in range(5_000, 0, -1))
    tracemalloc.start()
    try:
        assert macro_code.read(f"{statement}\n{chain}").signs
        assert tracemalloc.get_traced_memory()[1] < 40 * 2**20
    finally:
        tracemalloc.stop()
