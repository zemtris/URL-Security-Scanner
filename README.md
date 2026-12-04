URL Security & Threat Intelligence Analyzer

A desktop Python tool I built with Tkinter to inspect suspicious links before opening them in a browser. Instead of relying on a single blacklist, it runs a URL through 8 different checks—tracing hidden redirects, catching look-alike phishing domains, inspecting SSL certificates and static HTML forms, and querying VirusTotal.

Why I built this:
Most quick URL checkers either open the link in a headless browser or only look up a single database. I wanted a lightweight Windows utility that stays out of the way in the system tray, watches the clipboard when needed, and keeps my VirusTotal API key out of plain-text config files.

What it checks (8-Layer Pipeline):
1. Redirect & Short URL Tracer
   Follows HTTP 301/302 hops (bit.ly, tinyurl, etc.) without executing browser scripts to find out where a link actually lands.

2. URL Heuristics
   Flags raw IPv4 addresses, '@' domain-masking tricks, Punycode (xn--) homograph domains, unusually long URLs (> 85 chars), and deep subdomain chains.

3. Brand Typosquatting
   Uses Levenshtein edit-distance to catch domains trying to impersonate major platforms (Google, Microsoft, Apple, PayPal, Steam, Discord, Binance, major banks, etc.) by changing a character or two.

4. IP, ASN & Hosting Info
   Resolves the target domain to an IPv4 address and looks up its ASN, ISP, country, and whether it sits on a known proxy/VPN exit node.

5. SSL/TLS Certificate Check
   Connects directly to port 443 to verify HTTPS, print the certificate issuer and expiration date, and warn on unencrypted HTTP or invalid/self-signed certs.

6. Domain Age (WHOIS)
   Checks the domain registration date. Domains registered less than 30 days ago get flagged as high risk since throwaway phishing sites rarely last long.

7. Static HTML DOM Inspection
   Fetches the raw HTML (no JavaScript execution) to look for password input fields submitting data to an unrelated external domain, as well as hidden 0-pixel iframes.

8. VirusTotal API v3
   Checks the URL reputation across 90+ security vendors. If VirusTotal hasn't seen the URL before (HTTP 404), the tool submits it automatically for scanning.

Risk Scoring:
- 0 (SAFE): Nothing suspicious found.
- 1 - 3 (CAUTION): Minor red flags (redirects, newly registered domain under 6 months, proxy IP, etc.). Double-check the source before clicking.
- 4+ (DANGEROUS): Strong signs of phishing, spoofing, or malware. Do not enter credentials or download anything.

Extra Features:
- Windows Credential Manager Integration: Uses Python's keyring library to store the VirusTotal API key inside Windows Credential Manager. Nothing sensitive is hardcoded or saved in plain text.
- Clipboard Auto-Watcher: Toggle it on to automatically scan any URL you copy (Ctrl + C).
- System Tray Mode: Minimize the app to the Windows tray. If Clipboard Watcher catches a copied link while minimized, the window pops back up with the report.
- Batch Scan (.txt): Load a text file with one URL per line to scan multiple links concurrently using ThreadPoolExecutor.
- Local History & Export: Keeps the last 100 scans in scan_history.json (ignored by Git) and lets you export any report to a .txt file.

Files in this repo:
- main.py                 Entry point
- ui_app.py               Tkinter interface, clipboard watcher, batch scanner, and tray controller
- local_analyzer.py       Redirects, heuristics, Levenshtein check, IP/ASN, SSL, WHOIS, and HTML parser
- virustotal_service.py   VirusTotal API v3 client
- history_manager.py      JSON history storage
- config.py               Reads the API key from Windows Credential Manager
- run.bat                 Launches the GUI via pythonw without leaving a CMD window open
- build_exe.bat           Packages the project into a standalone .exe using PyInstaller
- requirements.txt        Dependencies

Setup (Windows 10 / 11, Python 3.10+):

1. Clone the repo and install dependencies:
   git clone https://github.com/zemtris/URL-Security-Scanner.git
   cd URL-Security-Scanner
   py -m pip install -r requirements.txt

2. Add your VirusTotal API key (Optional):
   Copy your 64-character VirusTotal API key to your clipboard, then run this one-liner in PowerShell to save it directly into Windows Credential Manager:
   py -c "import keyring, tkinter as tk; r = tk.Tk(); key = r.clipboard_get().strip(); r.destroy(); keyring.set_password('URLSecurityScanner', 'virustotal', key); print('Saved! Key length:', len(key))"

   (If you skip this step, layers 1 through 7 still work offline/locally and layer 8 is simply skipped.)

Running & Building:
- Double-click run.bat (or run "pyw main.py") to start the app without a console window.
- Double-click build_exe.bat to compile a standalone executable at dist\URLSecurityScanner.exe.

Note:
This tool is meant for defensive analysis and quick link triage. Automated checks can miss zero-day phishing pages, so always verify unexpected links manually.
