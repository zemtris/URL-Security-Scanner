# URL Security & Threat Intelligence Analyzer

A lightweight, multi-layered desktop security utility built with Python and Tkinter to detect phishing links, malicious domains, brand spoofing, and suspicious web infrastructure before you open them in a browser.

## Key Features

- **8-Layer Deep Security Analysis:**
  1. **Redirect & Short URL Tracer:** Uncovers hidden redirect chains and short links (`bit.ly`, `tinyurl`, etc.) to reveal the final destination URL.
  2. **URL Structure & Phishing Heuristics:** Detects raw IP-based URLs, `@` symbol obfuscation, Punycode (`xn--`) homograph attacks, excessive URL length, and deep subdomain nesting.
  3. **Brand Typosquatting Detection:** Uses Levenshtein distance algorithms to identify domains mimicking major global platforms (Google, Microsoft, Apple, PayPal, Steam, Discord, Binance, etc.).
  4. **Server IP, ASN & Geolocation Intelligence:** Resolves target IP addresses, identifies hosting providers/ASNs, and flags anonymous proxy/VPN exit nodes.
  5. **SSL/TLS Certificate Inspection:** Verifies HTTPS encryption validity, certificate issuer, and expiration status.
  6. **Domain Age Check (WHOIS):** Flags newly registered domains (< 30 days) commonly used in phishing campaigns.
  7. **Static HTML DOM Inspection:** Safely inspects raw HTML without executing JavaScript to detect hidden `<iframe>` elements and external credential-harvesting forms.
  8. **VirusTotal Threat Intelligence:** Queries VirusTotal API v3 across 90+ global security vendors.
- **Secure Credential Storage:** Stores the VirusTotal API Key in **Windows Credential Manager** via `keyring` — zero plain-text keys in source code.
- **Clipboard Auto-Watcher:** Automatically detects and scans copied URLs in real time.
- **System Tray Background Mode:** Minimizes quietly to the Windows System Tray while monitoring copied links.
- **Batch URL Scanner:** Multi-threaded scanning for bulk URL lists from `.txt` files.
- **Scan History & Report Export:** Saves local scan logs (`scan_history.json`) and exports detailed `.txt` reports.

## Project Structure

```text
URL-Security-Scanner/
├── config.py                # Loads VirusTotal API key from Windows Credential Manager
├── local_analyzer.py        # Core heuristic, typosquatting, SSL, WHOIS, IP/ASN & DOM engine
├── virustotal_service.py    # VirusTotal API v3 client
├── history_manager.py       # Local JSON history persistence
├── ui_app.py                # Tkinter GUI, Clipboard Watcher, Batch Scanner & System Tray
├── main.py                  # Application entry point
├── run.bat                  # Silent windowless launcher for Windows
├── build_exe.bat            # PyInstaller standalone executable builder
└── requirements.txt         # Python dependencies
