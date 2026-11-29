"""Checks that every project file exists and contains the right code.

Run from anywhere:   python tools/check_layout.py

For each file it looks for a line of code that only that file has. If a file is
missing, empty, or holds another file's code, it tells you which one.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MARKERS = {
    "core/models.py": "class ScanResult",
    "core/validation.py": "def validate_target",
    "core/services.py": "COMMON_SERVICES",
    "core/scanner.py": "def scan_ports",
    "core/banner.py": "def grab_banner",
    "core/runner.py": "on_resolved: ResolvedCallback",
    "analysis/risk_rules.py": "def assess_port",
    "analysis/cve_match.py": "def check_port",
    "analysis/checks.py": "def run_safety_checks",
    "data/risky_ports.json": '"port": 21',
    "data/known_vulnerabilities.json": "CVE-2011-2523",
    "tests/test_models.py": "def test_only_critical_can_reach_ten",
    "tests/test_validation.py": "def test_valid_targets_are_accepted",
    "tests/test_scanner.py": "def test_closed_port_is_detected",
    "tests/test_banner.py": "def test_ssh_versions",
    "tests/test_risk_rules.py": "def test_key_ratings",
    "tests/test_cve_match.py": "def test_vsftpd_backdoor_version",
    "tests/test_checks.py": "def test_anonymous_ftp_found",
    "tests/test_runner.py": "def test_full_scan_of_one_old_ssh_server",
    "tools/fake_lab.py": "def ftp_server",
    "gui/app.py": "self.palette = theme.apply(root)",
    "gui/theme.py": "def dark_title_bar",
    "gui/session.py": "on_resolved=lambda",
    "gui/formatting.py": "def target_text",
    "main.py": "from gui.app import main",
    "reports/export.py": "def export_csv",
    "reports/pdf_report.py": "def export_pdf",
    "tests/test_export.py": "def test_csv_has_one_row_per_open_port",
    "tests/test_pdf_report.py": "def test_pdf_is_created",
    "tests/test_target_info.py": "def test_target_text",
    "tests/test_theme.py": "def test_the_clicked_row_is_readable_and_unlike_any_risk_colour",
    "tests/test_gui_formatting.py": "def test_table_rows_show_open_ports_only_in_port_order",
    "tests/test_session.py": "def test_session_runs_a_scan_and_reports_everything",
}

# Files that are allowed to be empty but must exist.
MUST_EXIST = ["conftest.py", "core/__init__.py", "analysis/__init__.py",
              "reports/__init__.py", "gui/__init__.py"]


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore") if path.exists() else ""


problems = 0
for name, marker in MARKERS.items():
    path = ROOT / name
    text = read(path)
    if marker in text:
        print(f"  OK       {name}")
        continue
    problems += 1
    if not path.exists():
        hint = ""
        if (ROOT / (name + ".txt")).exists():
            hint = f"  -> found '{name}.txt'. Rename it to remove the .txt"
        print(f"  MISSING  {name}{hint}")
    elif not text.strip():
        print(f"  EMPTY    {name}  -> paste the code into it and save")
    else:
        owner = next((other for other, m in MARKERS.items() if other != name and m in text), None)
        if owner:
            print(f"  WRONG    {name}  -> it contains the code of {owner}")
        else:
            print(f"  OLD?     {name}  -> missing the expected code; paste the latest version")

for name in MUST_EXIST:
    if (ROOT / name).exists():
        print(f"  OK       {name}")
    else:
        problems += 1
        print(f"  MISSING  {name}  -> create an empty file with this name")

print()
if problems:
    print(f"{problems} file(s) need attention. Fix them, then run this again.")
else:
    print("All files are in the right place.")