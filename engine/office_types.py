"""The endings of Office files, in one place (CR-59).

Each check had a list of its own, and each list had other gaps: macros were not read in the
old add-ins and templates, and a program called `tool.xlam` was no disguise. The list is not in
`detectors`: the process that starts the scans needs it, and must not load every detector for it.
"""

# Office Open XML: a ZIP archive.
ZIPPED = frozenset({
    ".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlsb", ".xlam",
    ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".ppam", ".sldm"})
# The formats before 2007: one compound file.
COMPOUND = frozenset({".doc", ".dot", ".xls", ".xlt", ".xla", ".xlm", ".ppt", ".pot", ".pps", ".ppa"})
OFFICE = ZIPPED | COMPOUND
ADD_INS = frozenset({".xlam", ".xla", ".ppam", ".ppa"})
