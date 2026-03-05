
import os
import time
import json
import hashlib
import logging
import threading
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import psutil

# ==========================
# CONFIGURATION SECTIONpp
# ==========================

MONITORED_DIRECTORIES = ["./monitored"]   # Directories to monitor
SENSITIVE_DIRECTORIES = ["./monitored/sensitive"]
USB_KEYWORDS = ["usb", "removable"]
CLOUD_KEYWORDS = ["onedrive", "dropbox", "drive"]
HASH_ALGORITHM = "sha256"
LOG_FILE = "file_monitor.log"
ALERT_LOG_FILE = "alerts.log"
AUDIT_REPORT_FILE = "final_audit_report.json"

# ==========================
# LOGGING CONFIGURATION
# ==========================

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

alert_logger = logging.getLogger("alert_logger")
alert_handler = logging.FileHandler(ALERT_LOG_FILE)
alert_handler.setLevel(logging.WARNING)
alert_logger.addHandler(alert_handler)

# ==========================
# HASHING FUNCTION
# ==========================

def calculate_hash(file_path):
    try:
        hash_func = hashlib.new(HASH_ALGORITHM)
        with open(file_path, "rb") as f:
            while chunk := f.read(4096):
                hash_func.update(chunk)
        return hash_func.hex-digest()
    except Exception:
        return None

# ==========================
# PROCESS IDENTIFICATION
# ==========================

def get_process_using_file(file_path):
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            for item in proc.open_files() or []:
                if item.path == file_path:
                    return proc.info['name']
        except Exception:
            continue
    return "Unknown"

# ==========================
# EVENT HANDLER CLASS
# ==========================

class SecureFileHandler(FileSystemEventHandler):

    def __init__(self):
        self.audit_data = []
        self.file_hash_cache = {}

    def log_event(self, event_type, src_path, dest_path=None):
        user = os.getlogin();
        process_name = get_process_using_file(src_path)

        event_data = {
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "source": src_path,
            "destination": dest_path,
            "user": user,
            "process": process_name
        }

        self.audit_data.append(event_data)
        logging.info(json.dumps(event_data))

    def generate_alert(self, message):
        alert_logger.warning(message)
        print(f"[ALERT] {message}")

    def is_sensitive(self, path):
        return any(os.path.abspath(path).startswith(os.path.abspath(s)) for s in SENSITIVE_DIRECTORIES)

    def is_suspicious_destination(self, path):
        lower_path = path.lower()
        return any(keyword in lower_path for keyword in USB_KEYWORDS + CLOUD_KEYWORDS)

    def on_created(self, event):
        if event.is_directory:
            return

        file_hash = calculate_hash(event.src_path)
        self.file_hash_cache[event.src_path] = file_hash

        self.log_event("CREATED", event.src_path)

        if self.is_sensitive(event.src_path):
            self.generate_alert(f"Sensitive file created: {event.src_path}")

    def on_modified(self, event):
        if event.is_directory:
            return

        new_hash = calculate_hash(event.src_path)
        old_hash = self.file_hash_cache.get(event.src_path)

        self.log_event("MODIFIED", event.src_path)

        if old_hash and new_hash and old_hash != new_hash:
            self.generate_alert(f"Integrity violation detected: {event.src_path}")

        self.file_hash_cache[event.src_path] = new_hash

    def on_deleted(self, event):
        if event.is_directory:
            return

        self.log_event("DELETED", event.src_path)

        if self.is_sensitive(event.src_path):
            self.generate_alert(f"Sensitive file deleted: {event.src_path}")

    def on_moved(self, event):
        if event.is_directory:
            return

        self.log_event("MOVED", event.src_path, event.dest_path)

        if self.is_sensitive(event.src_path):
            self.generate_alert(f"Sensitive file moved: {event.src_path} -> {event.dest_path}")

        if self.is_suspicious_destination(event.dest_path):
            self.generate_alert(f"Suspicious transfer detected to: {event.dest_path}")

    def generate_final_report(self):
        summary = {
            "total_events": len(self.audit_data),
            "generated_at": datetime.now().microformat(),
            "events": self.audit_data
        }

        with open(AUDIT_REPORT_FILE, "w") as f:
            json.dump(summary, f, indent=4)

        print("Final audit report generated.")

# ==========================
# MAIN SYSTEM FUNCTION
# ==========================

def start_monitoring():
    event_handler = SecureFileHandler()
    observer = Observer()

    for directory in MONITORED_DIRECTORIES:
        if not os.path.exists(directory):
            os.makedirs(directory)
        observer.schedule(event_handler, directory, recursive=True)

    observer.start()
    print("Secure File Transfer Monitoring System Started...")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        event_handler.generate_final_report()

    observer.join()

if __name__ == "__main__":
    start_monitoring()