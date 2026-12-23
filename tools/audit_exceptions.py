"""Known vulnerabilities that the dependency audits pass over for a limited time.

quality.yml, dependency-audit.yml and tools/refresh_locks.py ask this file. An entry needs the
owner's word, the reason why the fault does not reach this program, and a last day. After that
day the audits fail again, so an exception cannot be forgotten.

    pip-audit ... $(python tools/audit_exceptions.py)
"""

from __future__ import annotations

from datetime import date
from typing import Dict, List, Optional

EXCEPTIONS: Dict[str, date] = {
    # Pillow 13.0.0, the newest release: a division in its ImageMath module can crash the
    # program. Nothing here imports that module (tests/test_audit_exceptions.py), and on
    # 2026-12-22, when the owner agreed, neither did any package of the locks that works with
    # pictures. The correction is written (python-pillow/Pillow#10641) and planned for
    # 13.1.0 on 2027-01-02. Refresh the locks then and remove the entry: the monthly
    # lock-refresh runs on the 1st, a day too early.
    "CVE-2026-137940": date(2027, 1, 10),
}


def options(today: Optional[date] = None) -> List[str]:
    """The arguments for pip-audit: the exceptions that hold on this day."""
    day = today or date.today()
    return [arg for name, last in EXCEPTIONS.items() if day <= last
            for arg in ("--ignore-vuln", name)]


if __name__ == "__main__":
    print(" ".join(options()))
