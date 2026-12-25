# Port Check

A Python command-line tool that checks TCP ports on a computer and identifies whether they are open, closed, or filtered. It can scan multiple ports, identify service banners, and save scan results to a log file.

**Built for:** Workora Cyber Security Internship — Task 2 (Port Status Checker)

![Port Check running in terminal](Screenshot_scan.png)

## What It Does

- Accepts individual ports, comma-separated lists, and port ranges such as `22,80,8000-8010`.
- Validates port input and reports invalid values.
- Resolves hostnames and identifies whether the target is this computer, a local network, or the internet.
- Requires explicit permission before scanning internet addresses.
- Checks multiple TCP ports concurrently.
- Identifies open, closed, and filtered ports.
- Handles network errors and reports useful details.
- Reads service banners from open ports when available.
- Cleans banner output before displaying it.
- Saves scan information, settings, results, and timestamps to a log file.

## Requirements

- Python 3.10 or newer.
- No additional Python packages are required.

## How to Run

**1. Start the practice services**

```bash
python practice_server.py
```

Keep this terminal open.

**2. Open a second terminal and run the scanner**

```bash
python portcheck.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt
```

**3. Run the automated checks**

```bash
python check.py
```

## Test Results

All **16 of 16 automated checks passed**.

The scanner was also tested against the five local practice services running on `127.0.0.1`.

### Manual Test Results

The practice scan checked 11 TCP ports and reported:

| Result | Count |
|---|---:|
| Open | 5 |
| Closed | 6 |
| Filtered | 0 |
| Errors | 0 |

The scanner identified these practice services:

- Port 6101 — SSH
- Port 6102 — FTP
- Port 6103 — Mail
- Port 6104 — Web
- Port 6105 — Open but silent (no banner received)

The scan completed successfully and saved its results to `scan-log.txt`.

![Successful practice scan](Screenshot_scan.png)

![Automated test results](Screenshot_checks.png)

## Project Files

| File | Description |
|---|---|
| `scanner.py` | Core scanning logic |
| `portcheck.py` | Command-line interface |
| `practice_server.py` | Local practice services |
| `check.py` | Automated project checks |
| `scan-log.txt` | Example scan log |
| `README.md` | Project documentation |

## What I Learned

Through this project, I learned how TCP port checking works and how open, closed, and filtered ports differ. I also explored hostname resolution, concurrent connections, timeouts, and service banners. Understanding how the different parts of the scanner work together is something I want to improve further.

## Responsible Use

This tool is intended for my own computer, local practice environments, or systems I have explicit permission to test.

The practice services listen only on `127.0.0.1`. Always obtain permission before scanning systems you do not own.

