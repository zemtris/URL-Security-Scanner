import datetime
import json
import os
import sys
class HistoryManager:
    def __init__(self, history_file="scan_history.json"):
        if getattr(sys, "frozen", False):
            base_dir = os.path.dirname(sys.executable)
        else:
            base_dir = os.path.dirname(os.path.abspath(__file__))
        self.filepath = os.path.join(base_dir, history_file)
    def load_history(self):
        if not os.path.exists(self.filepath):
            return []
        try:
            with open(self.filepath, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return []
    def add_record(self, original_url, final_url, risk_score, verdict, report_text):
        records = self.load_history()
        entry = {
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "original_url": original_url,
            "final_url": final_url,
            "risk_score": risk_score,
            "verdict": verdict,
            "report": report_text,
        }
        records.insert(0, entry)
        records = records[:100]
        try:
            with open(self.filepath, "w", encoding="utf-8") as f:
                json.dump(records, f, indent=4, ensure_ascii=False)
        except Exception:
            pass
    def clear_history(self):
        try:
            with open(self.filepath, "w", encoding="utf-8") as f:
                json.dump([], f)
        except Exception:
            pass