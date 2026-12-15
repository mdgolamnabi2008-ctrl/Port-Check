# Port Check

A command-line tool that checks which TCP ports on a computer answer, tells open, closed and filtered apart, reads what each service says first, and saves a log of every scan.

**Built for:** Workora Cyber Security, Task 2 (Port Status Checker)

## What it does

- Reads ports and ranges such as `22,80,8000-8010`, and names any mistake in them.
- Says whether the target is this computer, the local network or the internet, and asks for permission before scanning the internet.
- Supports concurrent port checks with a configurable worker limit.
- Tells open, closed and filtered apart, and reports other network errors with their reason.
- Reads what each open port says first (its banner) and makes it safe to print.
- Saves a log with the time, target, settings, totals and port results.

## Run it

1. Install Python 3.10 or newer.
2. Start the practice services: `python practice_server.py`, and leave that terminal open.
3. In a second terminal, run: `python portcheck.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt`.
4. Run the automated checks: `python check.py`.

## How I checked it

- Ran `python check.py` — all 16 automated checks passed.
- Started the practice services using `python practice_server.py`.
- Manually scanned `127.0.0.1` ports 6100–6110 with banner detection enabled.
- Verified 5 open ports, 6 closed ports and 0 errors.
- Confirmed that `scan-log.txt` was successfully generated.

## Use it responsibly

I scan only my own computer or a machine I have written permission to test. The tool asks for `--i-have-permission` before scanning an internet address, and the practice services listen on `127.0.0.1` only.

## What this project taught me

I learned how TCP connections work and how to distinguish open, closed, filtered and error states. Implementing concurrent checks, handling network exceptions and cleaning service banners were challenging parts of this project. Next, I would like to improve the command-line interface, logging and testing while keeping the tool safe to use.

## Screenshots

### Automated Tests — 16/16 PASS

![Automated test results](screenshots/check-test.png)

### Port Scan Output

![Port scan output](screenshots/scan-test.png)