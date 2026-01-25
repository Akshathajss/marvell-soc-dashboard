import logging
from datetime import datetime

LOG_FILE = "security.log"

def collect_event(ip, event, severity="INFO"):
    log_line = f"{datetime.now()} | {ip} | {event} | {severity}\n"

    with open(LOG_FILE, "a") as f:
        f.write(log_line)

    return log_line
