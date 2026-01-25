import os
import sys
import django
import random
from datetime import datetime

# setup django path
sys.path.append(os.path.dirname(os.path.dirname(__file__)))

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "app.settings")
django.setup()


LOG_FILE = "security.log"


def write_log(ip, event, severity="INFO"):
    line = f"{datetime.now()} | {ip} | {event} | {severity}\n"

    with open(LOG_FILE, "a") as f:
        f.write(line)


print("Simulating attacks...")

# simulate brute force
for _ in range(7):
    write_log("192.168.1.10", "Failed login attempt", "HIGH")

# simulate malware upload
write_log("10.0.0.5", "unknown file upload", "CRITICAL")

# simulate normal activity
write_log("172.16.0.2", "User login success", "INFO")

print("Fake attack logs written to security.log")
