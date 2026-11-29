# Network Port Scanner and Security Assessment Tool

A tool that finds the open ports on a computer, works out what software is running behind
them, and explains in plain language what is risky and how to fix it. It has a window
(GUI), and it can save a PDF report, a CSV file, or a JSON file of the results.

> **Use it responsibly.** Only scan computers and networks that you own or have permission
> to test. The tool only *looks*: it connects to ports and reads what they say. It does not
> attack, guess passwords, or change anything.

## What it does

| Step | What happens |
|---|---|
| 1. Scan | Checks each port in a range (or 35 common ports for a quick scan) and reports it as open, closed, or no response. Many ports are checked at the same time. |
| 2. Identify | Reads the "hello" message from open ports to find the software and version, for example `OpenSSH 7.4p1` or `Apache 2.4.49`. |
| 3. Rate | 28 risky-port rules (for example Telnet, SMB, RDP, databases) give each open port a rating: Low, Medium, High, or Critical. |
| 4. Known problems | Compares the software versions to a hand-checked list of 15 known weaknesses (CVEs) in vsFTPd, ProFTPD, OpenSSH, Apache, IIS, Exim, MySQL, MariaDB, and nginx. |
| 5. Safety checks | Read-only checks: unprotected services (FTP, POP3, IMAP, HTTP), anonymous FTP login, and TLS certificates (expired, expiring, self-signed, old TLS 1.0/1.1). |
| 6. Report | Overall risk rating and score, a findings list with fixes, and exports to PDF, CSV, and JSON. |

When you enter a website name, the tool shows the IP address it resolved to, like Nmap does:
`Target: scanme.nmap.org (45.33.32.156)`.

### How the score works

Each finding has points: Low 1, Medium 3, High 6, Critical 10. The overall score starts with the
points of the worst finding, then adds 1 for each other finding (at most +2). Only a Critical
finding can reach 10. The overall rating is the most serious finding.
Example: one High (6) plus two Lows = 8 out of 10, rated High.

## Requirements

* Python 3.10 or newer (the window uses Tkinter, which is included with the standard
  Windows installer from python.org)
* The packages in `requirements.txt` (`reportlab` for the PDF report, `pytest` for the tests)

```
pip install -r requirements.txt
```

## Running it

**The window:**

```
python main.py
```

Enter a target (IP address or website name), choose a port range or Quick scan, and press
**Start Scan**. Click a port in the table to see its details. When the scan finishes, use
**Save PDF Report**, **Export CSV**, or **Export JSON**. Files are offered in the `output` folder.

**The command line** (prints the same results as text):

```
python -m core.runner 127.0.0.1 1 1024
python -m core.runner scanme.nmap.org --quick
python -m core.runner 127.0.0.1 8000 9400 --no-checks
```

## Trying it safely

Safe places to test: your own computer, a virtual machine you set up, or `scanme.nmap.org`
(its owners allow test scans, but please use a quick scan and do not repeat it again and again).

**Demo lab.** `tools/fake_lab.py` opens six local ports that only *pretend* to be old or badly
set up software (it just sends greeting text; nothing in it is vulnerable). Use two terminals:

```
python tools/fake_lab.py                     # terminal 1: leave it running
python main.py                               # terminal 2: scan 127.0.0.1, ports 8000 to 9400
```

You should see six open ports and an overall rating of Critical (10/10). Press Ctrl+C in terminal 1
to stop the lab.

## Tests

```
python -m pytest tests -q
```

There are 144 tests. Some start tiny servers on your own computer, so Windows may show a firewall
prompt the first time. `python tools/check_layout.py` checks that every project file is in the
right place and has the right content.

## Project layout

```
main.py                    starts the window
core/                      the scanning engine (no window code)
  models.py                Finding, PortRecord, ScanResult and the scoring rule
  validation.py            checks what the user typed, resolves names to IP addresses
  scanner.py               checks ports (open / closed / no response)
  services.py              port number -> service name; the quick-scan list
  banner.py                reads software and version from open ports
  runner.py                runs a whole scan, start to finish (also a command-line tool)
analysis/                  turns raw results into findings
  risk_rules.py            risky-port rules and the overall summary
  cve_match.py             matches software versions to known weaknesses
  checks.py                anonymous FTP, unprotected services, TLS certificate checks
reports/
  export.py                CSV and JSON files
  pdf_report.py            the PDF report
gui/                       the window (app.py), the background scan (session.py), the text it shows (formatting.py)
data/
  risky_ports.json         the 28 risky-port rules (plain text, easy to edit)
  known_vulnerabilities.json   the 15 known-problem entries
tests/                     the automatic tests
tools/                     fake_lab.py (demo lab) and check_layout.py
```

The risky-port rules and the known-problem list are plain JSON files. You can change a rating or
add an entry without touching any code; a broken file gives a clear error message.

## Limits (please read)

* **Known-problem matches come only from the version the service reports.** Some vendors (Debian,
  Ubuntu, Red Hat...) fix a problem without changing the version number, so a match means
  "may be affected", never "is definitely affected". Each such finding says so.
* **TCP connect scanning only.** No UDP, no stealth (SYN) scanning, no operating-system detection.
  Names are resolved to an IPv4 address.
* **Scanning your own computer shows what is listening, not what other computers can reach.**
  Your firewall decides that. On Windows, closed local ports take about 2 seconds each to refuse a
  connection, so a full 65,535-port scan of your own computer takes several minutes (other
  computers are much faster). The window warns you before such a scan.
* **The risk ratings are judgments.** They assume the port can be reached by people you do not
  trust. A report is a starting point for a review, not a guarantee that a system is secure.
* The list of known problems is small on purpose (each entry was checked by hand). It is not a
  replacement for a full vulnerability scanner.

## Troubleshooting

| Problem | What to do |
|---|---|
| `No module named 'reportlab'` | `python -m pip install reportlab` |
| `No module named 'core'` when running tests | Run the command from the project folder (the one containing `conftest.py`) |
| Closed ports show as "no response" when scanning your own computer | Use the window or `core.runner`; they wait longer for local scans automatically |
| `python tools/check_layout.py` reports `WRONG`, `EMPTY`, or `MISSING` | A file has the wrong content or the wrong name (check that Windows has not added `.txt`) |