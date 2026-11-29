# Demo script (about 6 minutes)

## Before you start (2 minutes, do it once)

1. Close other programs. Make sure the project folder is the current folder in two terminals.
2. Terminal 1: `python tools/fake_lab.py` (leave it running).
3. Run `python -m pytest tests -q` once beforehand (expect **144 passed**) so you can say it passed.
4. Open the window: `python main.py`. Click OK on the notice.
5. Optional: have a PDF viewer ready, and a finished report saved as a backup (see the end).

## 1. Introduce the problem (30 seconds)

*"Open ports are doors into a computer. This tool finds them, works out what software is behind
each door, and explains in plain language what is risky and how to fix it."*

Point out: the warning at startup. *"It only scans systems you own or have permission to test."*

## 2. A normal scan of the demo lab (2 minutes)

Settings: Target `127.0.0.1`, Start `8000`, End `9400`, safety checks ticked. Click **Start Scan**.

Say while it runs: *"It checks the ports many at a time, then reads each open port's greeting to find
the software and version, then checks them against rules and a list of known weaknesses."*

When it finishes (about 10-15 seconds on Windows):

* Point to the six rows and the colours (red = Critical, orange = High, yellow = Medium, green = Low).
* Point to the summary: **Overall risk: Critical (10/10)**.
* Click **9021** (vsFTPd 2.3.4). Read the first finding: the backdoor, with its CVE number and the fix.
  Scroll to show two more: plain-text FTP and anonymous login.
* Click **8443**: expired and self-signed certificate.
* Click **9081** (nginx 1.18.0): only a Low finding. *"Not everything is red; an up-to-date server comes out clean."*

## 3. Domain names and permission (1 minute)

* Type `scanme.nmap.org`, tick **Quick scan**, click Start. The **permission question** appears.
  *"For anything that isn't your own computer, it asks whether you have permission."*
  Click **Yes** (this server is provided by the Nmap project for test scans; keep it to one quick scan).
* Point to the line `Target: scanme.nmap.org (45.33.32.156)`. *"Like Nmap, it shows which IP address the name became."*
* (If there is no internet, skip this step, or click **No** and say that it stops there.)

## 4. Mistakes are handled (30 seconds)

* Type `999.1.1.1` and click Start: *"A clear message, not a crash."*
* Optional: scan `127.0.0.1` ports `1` to `65535`, click **Stop** after a few seconds: *"Stop keeps what was found and labels the result as partial, not safe."*

## 5. The report (1 minute)

* Scan the demo lab again if needed. Click **Save PDF Report**, save, and click Yes to open it.
* Show: the summary box, the colour-coded port table, a finding with "What it means / How to fix it",
  and the **Notes and limits** page.
* Mention **Export CSV** (opens in Excel) and **Export JSON** (for other programs).

## 6. Close (30 seconds)

*"The engine is separate from the window, so the same scan runs from the command line.
It has 144 automatic tests. The risky-port rules and known-problem list are plain text files that
can be edited."* Ending line: *"Next steps: more known weaknesses, UDP scanning, scanning a whole network."*

## Questions you may get, and short answers

**Why a "connect" scan and not a stealth (SYN) scan?**
It works without administrator rights and is reliable. SYN scanning needs raw sockets; Nmap already does that well, and stealth is not the goal of an assessment tool.

**Can it give false alarms?**
Yes, and the report says so. Matches come from the reported version only, and some vendors patch without changing the version number. The tool says "may be affected" and tells you to confirm.

**Is this legal?**
Only on systems you own or have permission to test. The tool asks for confirmation before scanning anything that is not your own computer or private network. It never attempts logins other than a single anonymous FTP check, and never guesses passwords.

**How is the score calculated?**
Low 1, Medium 3, High 6, Critical 10 points. Start from the worst finding, add 1 per other finding (at most +2). Only a Critical can reach 10.

**How is it different from Nmap?**
Nmap is a far more capable scanner. This tool concentrates on the assessment: it turns open ports into rated findings with plain-language fixes, and writes a report.

**Why is a scan of my own computer slow on Windows?**
Windows takes about 2 seconds to refuse a connection to a closed local port. The tool compensates (longer wait, more checks at once) and warns before very large local scans.

## If something goes wrong

* **The window won't open:** run `python -m core.runner 127.0.0.1 8000 9400` and show the text results instead.
* **The lab isn't running:** the table will be empty. Start `python tools/fake_lab.py` and scan again.
* **No internet:** skip `scanme.nmap.org`; the rest of the demo is local.
* **PDF won't open:** show the CSV or JSON, or open the backup report saved in advance.
* **A firewall pop-up appears:** choose Allow (the servers only listen on your own computer) or Cancel; either way the demo continues.