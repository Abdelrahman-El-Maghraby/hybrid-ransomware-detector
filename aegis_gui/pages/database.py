"""Known malware page: the list of malware fingerprints (hashes)."""

import os
from typing import Any

from aegis_gui.common import AMBER_SOFT, MUTED, OK, RED_SOFT, RS, filedialog
from aegis_gui.pages.base import BasePage
from aegis_gui.widgets import Group, quiet_button


class DatabasePage(BasePage):
    def __init__(self, app: Any) -> None:
        super().__init__(app, "Known malware", scroll=True)
        self.list_row = Group(
            self.body, app, note="A file whose fingerprint (MD5) is on the list is recognised at once. "
                                 "The other checks work without a list. To import one, choose a CSV "
                                 "file with the columns FileName, md5Hash and Benign, where Benign is "
                                 "0 for malware. Kaggle has public datasets of this kind."
        ).rows.add("")
        quiet_button(self.list_row.right, text="Import a list…", command=self._import).pack()

    def on_show(self) -> None:
        scanner = self.app.scanner
        known = len(scanner.hash_database)
        if known:
            title, text, colour = f"{known:,} known malware files", scanner.kaggle_db_path, MUTED
        elif os.path.exists(scanner.kaggle_db_path):
            title, colour = "The list holds no malware", AMBER_SOFT
            text = f"Check its Benign column: {scanner.kaggle_db_path}"
        else:
            title, text, colour = "No list yet", "This is optional.", MUTED
        self.list_row.title.configure(text=title)
        self.list_row.say(text, colour)

    def _import(self) -> None:
        chosen = filedialog.askopenfilename(title="Choose a list of malware fingerprints",
                                            filetypes=[("CSV files", "*.csv"),
                                                       ("All files", "*.*")])
        if not chosen:
            return
        outcome = RS.import_hash_database(chosen)
        if outcome["ok"]:
            self.app.scanner.hash_database = self.app.scanner._load_kaggle_database()
        self.on_show()
        self.list_row.say(f"Imported {outcome['entries']:,} rows." if outcome["ok"]
                          else f"Not imported: {outcome['message']}",
                          OK if outcome["ok"] else RED_SOFT)
