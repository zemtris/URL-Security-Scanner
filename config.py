import keyring
VIRUSTOTAL_API_KEY = keyring.get_password("URLSecurityScanner", "virustotal") or ""