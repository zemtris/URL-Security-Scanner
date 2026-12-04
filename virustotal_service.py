import base64
import requests
class VirusTotalScanner:
    def __init__(self, api_key, log_callback):
        self.api_key = api_key
        self.log = log_callback
        self.base_url = "https://www.virustotal.com/api/v3/urls"
    def scan_url(self, url):
        try:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            endpoint = f"{self.base_url}/{url_id}"
            headers = {"x-apikey": self.api_key}
            response = requests.get(endpoint, headers=headers, timeout=10)
            if response.status_code == 404:
                self.log("  -> New URL detected. Submitting to VirusTotal for analysis...", "INFO")
                submit_res = requests.post(
                    self.base_url,
                    headers=headers,
                    data={"url": url},
                    timeout=10,
                )
                if submit_res.status_code == 200:
                    self.log("  -> Submitted successfully! Click 'SCAN URL' again in 15 seconds for results.", "WARN")
                else:
                    self.log(f"  -> Failed to submit URL to VirusTotal (HTTP {submit_res.status_code}).", "DANGER")
                return 0
            if response.status_code == 401:
                self.log("  -> [ERROR] Invalid VirusTotal API Key!", "DANGER")
                return 0
            if response.status_code == 200:
                data = response.json()
                stats = data["data"]["attributes"]["last_analysis_stats"]
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                harmless = stats.get("harmless", 0)
                undetected = stats.get("undetected", 0)
                total = malicious + suspicious + harmless + undetected
                self.log(f"  -> Results across {total} global security vendors:", "INFO")
                self.log(f"     + Malicious : {malicious}", "DANGER" if malicious > 0 else "INFO")
                self.log(f"     + Suspicious: {suspicious}", "WARN" if suspicious > 0 else "INFO")
                self.log(f"     + Harmless  : {harmless}", "SAFE")
                if malicious > 0:
                    return malicious * 3
                elif suspicious > 0:
                    return suspicious
                return 0
            self.log(f"  -> Unexpected response from VirusTotal (HTTP {response.status_code}).", "WARN")
            return 0
        except Exception as e:
            self.log(f"  -> Error connecting to VirusTotal API: {e}", "DANGER")
            return 0