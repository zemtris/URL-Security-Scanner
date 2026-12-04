import datetime
import re
import socket
import ssl
from urllib.parse import urlparse
import requests
import whois
class LocalURLAnalyzer:
    def __init__(self, log_callback):
        self.log = log_callback
        self.protected_brands = [
            "google.com",
            "youtube.com",
            "gmail.com",
            "facebook.com",
            "instagram.com",
            "whatsapp.com",
            "x.com",
            "twitter.com",
            "linkedin.com",
            "tiktok.com",
            "reddit.com",
            "microsoft.com",
            "live.com",
            "outlook.com",
            "office.com",
            "apple.com",
            "icloud.com",
            "amazon.com",
            "paypal.com",
            "stripe.com",
            "netflix.com",
            "spotify.com",
            "github.com",
            "gitlab.com",
            "cloudflare.com",
            "dropbox.com",
            "adobe.com",
            "zoom.us",
            "steampowered.com",
            "steamcommunity.com",
            "epicgames.com",
            "riotgames.com",
            "discord.com",
            "twitch.tv",
            "roblox.com",
            "binance.com",
            "coinbase.com",
            "kraken.com",
            "metamask.io",
            "chase.com",
            "bankofamerica.com",
            "wellsfargo.com",
            "citibank.com",
            "hsbc.com",
            "dhl.com",
            "fedex.com",
            "ups.com",
        ]
    def levenshtein_distance(self, s1, s2):
        if len(s1) < len(s2):
            return self.levenshtein_distance(s2, s1)
        if len(s2) == 0:
            return len(s1)
        previous_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row
        return previous_row[-1]
    def check_typosquatting(self, domain):
        clean_domain = domain.lower()
        if clean_domain.startswith("www."):
            clean_domain = clean_domain[4:]
        for brand in self.protected_brands:
            if clean_domain == brand or clean_domain.endswith("." + brand):
                self.log(f"  -> Verified official domain ({brand}).", "SAFE")
                return 0
            brand_name = brand.split(".")[0]
            domain_parts = clean_domain.split(".")
            main_part = domain_parts[-2] if len(domain_parts) >= 2 else clean_domain
            distance = self.levenshtein_distance(main_part, brand_name)
            if 0 < distance <= 2 and len(brand_name) >= 4:
                self.log(
                    f"  -> [WARNING] Potential brand spoofing! '{clean_domain}' closely mimics '{brand}'.",
                    "DANGER",
                )
                return 3
            if brand_name in clean_domain and not clean_domain.endswith(brand) and len(brand_name) >= 4:
                self.log(
                    f"  -> [WARNING] Suspicious keyword '{brand_name}' embedded in third-party domain '{clean_domain}'.",
                    "DANGER",
                )
                return 3
        self.log("  -> No brand typosquatting patterns detected.", "SAFE")
        return 0
    def check_redirects(self, url):
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        try:
            response = requests.head(url, allow_redirects=True, timeout=8, headers=headers)
            return response.url
        except requests.RequestException:
            try:
                response = requests.get(url, allow_redirects=True, timeout=8, headers=headers, stream=True)
                return response.url
            except requests.RequestException as e:
                self.log(f"  -> Unable to connect directly to the server ({e}).", "WARN")
                return url
    def analyze_heuristics(self, url, domain):
        score = 0
        ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
        if ip_pattern.match(domain):
            self.log("  -> [WARNING] URL uses a raw IP address instead of a domain name!", "DANGER")
            score += 3
        if "@" in url:
            self.log("  -> [WARNING] URL contains '@' symbol (domain obfuscation technique).", "DANGER")
            score += 3
        if len(url) > 85:
            self.log(f"  -> [NOTICE] URL is unusually long ({len(url)} characters), may hide malicious parameters.", "WARN")
            score += 1
        if domain.count(".") >= 3:
            self.log(f"  -> [NOTICE] Domain contains multiple subdomain levels ({domain}).", "WARN")
            score += 1
        if "xn--" in domain:
            self.log("  -> [WARNING] Domain uses Punycode encoding (potential homograph spoofing).", "DANGER")
            score += 2
        if score == 0:
            self.log("  -> URL structure looks clean with no obfuscation patterns.", "SAFE")
        return score
    def check_ip_infrastructure(self, domain):
        try:
            ip_address = socket.gethostbyname(domain)
            self.log(f"  -> Resolved IP Address: {ip_address}", "INFO")
            res = requests.get(
                f"http://ip-api.com/json/{ip_address}?fields=status,country,isp,org,as,proxy,hosting",
                timeout=6,
            )
            if res.status_code == 200:
                info = res.json()
                if info.get("status") == "success":
                    country = info.get("country", "Unknown")
                    isp = info.get("isp", "Unknown")
                    asn = info.get("as", "Unknown")
                    is_proxy = info.get("proxy", False)
                    is_hosting = info.get("hosting", False)
                    self.log(f"  -> Location & Provider: {country} | {isp} ({asn})", "INFO")
                    if is_proxy:
                        self.log("  -> [WARNING] Server IP is flagged as an anonymous proxy/VPN exit node.", "WARN")
                        return 1
                    if is_hosting:
                        self.log("  -> Hosted on cloud/datacenter infrastructure.", "INFO")
            return 0
        except Exception as e:
            self.log(f"  -> Could not resolve IP infrastructure ({e}).", "WARN")
            return 0
    def inspect_safe_dom(self, url, domain):
        score = 0
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        try:
            response = requests.get(url, headers=headers, timeout=8, allow_redirects=True)
            content_type = response.headers.get("Content-Type", "").lower()
            if "text/html" not in content_type:
                self.log(f"  -> Non-HTML content returned ({content_type}).", "INFO")
                return 0
            html = response.text[:150000]
            has_password_field = bool(re.search(r'<input[^>]+type=["\']?password["\']?', html, re.IGNORECASE))
            if has_password_field:
                self.log("  -> [NOTICE] Page contains a password input field (Login/Credential form).", "WARN")
                form_actions = re.findall(r'<form[^>]+action=["\']([^"\']+)["\']', html, re.IGNORECASE)
                for action in form_actions:
                    if action.startswith("http"):
                        action_domain = urlparse(action).hostname
                        if action_domain and action_domain != domain and not action_domain.endswith("." + domain):
                            self.log(
                                f"  -> [WARNING] Credential form submits data to an external domain: {action_domain}!",
                                "DANGER",
                            )
                            score += 3
            hidden_iframes = re.findall(
                r'<iframe[^>]+(display\s*:\s*none|visibility\s*:\s*hidden|width=["\']?0|height=["\']?0)',
                html,
                re.IGNORECASE,
            )
            if hidden_iframes:
                self.log(f"  -> [WARNING] Detected {len(hidden_iframes)} hidden iframe(s) in page source!", "DANGER")
                score += 2
            if score == 0 and not has_password_field:
                self.log("  -> Static HTML DOM inspection clean (no suspicious forms or hidden iframes).", "SAFE")
            return score
        except Exception as e:
            self.log(f"  -> Could not fetch static HTML content ({e}).", "WARN")
            return 0
    def check_ssl_certificate(self, scheme, domain):
        if scheme != "https":
            self.log("  -> [WARNING] Website does not use HTTPS (unencrypted connection).", "DANGER")
            return 2
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=6) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    issuer = dict(x[0] for x in cert["issuer"])
                    org = issuer.get("organizationName", "Unknown")
                    not_after = cert["notAfter"]
                    self.log(f"  -> Valid SSL certificate. Issued by: {org}", "SAFE")
                    self.log(f"  -> SSL Expiration Date: {not_after}", "INFO")
                    return 0
        except Exception as e:
            self.log(f"  -> [WARNING] Invalid or self-signed SSL certificate ({e}).", "DANGER")
            return 2
    def check_domain_age(self, domain):
        try:
            w = whois.whois(domain)
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            if creation_date:
                if creation_date.tzinfo is not None:
                    creation_date = creation_date.replace(tzinfo=None)
                age_days = (datetime.datetime.now() - creation_date).days
                self.log(f"  -> Domain Registration Date: {creation_date.strftime('%Y-%m-%d')} ({age_days} days old)", "INFO")
                if age_days < 30:
                    self.log("  -> [WARNING] Domain was registered less than 30 days ago (high phishing risk!).", "DANGER")
                    return 3
                elif age_days < 180:
                    self.log("  -> [NOTICE] Domain is less than 6 months old.", "WARN")
                    return 1
                else:
                    self.log("  -> Established domain with good historical age.", "SAFE")
                    return 0
            else:
                self.log("  -> Could not retrieve domain creation date from WHOIS.", "WARN")
                return 0
        except Exception:
            self.log("  -> WHOIS lookup unavailable (privacy-protected domain or restricted TLD).", "WARN")
            return 0