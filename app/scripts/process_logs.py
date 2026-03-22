import os
import sys
import django
import joblib
from datetime import datetime
from django.utils import timezone
import pandas as pd

# Setup Django environment
sys.path.append(os.path.dirname(os.path.dirname(__file__)))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "app.settings")
django.setup()

from dashboard.models import Alert
from django.core.mail import send_mail
from django.conf import settings

# Optional: Desktop notifications
try:
    from plyer import notification
    DESKTOP_NOTIFY = True
except ImportError:
    DESKTOP_NOTIFY = False

# --------------------- Config ---------------------
LOG_FILE = os.path.join(os.path.dirname(__file__), "../security.log")
MODEL_PATH = os.path.join(os.path.dirname(__file__), "ml_model", "malware_model.joblib")

# Load ML model
clf = joblib.load(MODEL_PATH)

# --------------------- Helper Functions ---------------------

def notify_desktop(alert):
    if DESKTOP_NOTIFY and alert.severity in ["CRITICAL", "HIGH"]:
        notification.notify(
            title=f"Critical Threat: {alert.threat_type}",
            message=f"IP: {alert.source_ip}\nSeverity: {alert.severity}",
            timeout=10
        )

def send_critical_email(alert):
    try:
        subject = f"Critical Alert: {alert.threat_type}"
        message = f"""
Time: {alert.timestamp}
Source IP: {alert.source_ip}
Threat: {alert.threat_type}
Severity: {alert.severity}
Status: {alert.status}
"""
        send_mail(subject, message, settings.EMAIL_HOST_USER, ['recipient@example.com'])
    except Exception as e:
        print("Email failed:", e)

def extract_features(event, severity):
    """Match the feature names to the model: event_len, severity_code"""
    feature_map = {
        "severity_code": {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}.get(severity, 0),
        "event_len": len(event)
    }
    return pd.DataFrame([feature_map])

def parse_line(line):
    """Parse a single log line and predict threat type"""
    try:
        parts = [x.strip() for x in line.split('|')]
        if len(parts) != 4:
            print("Skipping malformed line:", line)
            return None

        timestamp = datetime.strptime(parts[0], "%Y-%m-%d %H:%M:%S.%f")
        timestamp = timezone.make_aware(timestamp)

        source_ip = parts[1]
        event_text = parts[2]
        severity = parts[3]

        features = extract_features(event_text, severity)
        predicted_threat = clf.predict(features)[0]

        return timestamp, source_ip, predicted_threat, severity
    except Exception as e:
        
        return None

# --------------------- Main Processing ---------------------

def process_logs():
    if not os.path.exists(LOG_FILE):
        print("No security.log found.")
        return

    with open(LOG_FILE, "r") as f:
        lines = f.readlines()

    print("Reading from:", LOG_FILE)
    print("Lines found:", len(lines))

    count = 0
    for line in lines:
        parsed = parse_line(line)
        if parsed:
            timestamp, source_ip, threat_type, severity = parsed

            # Check if alert already exists
            exists = Alert.objects.filter(
                timestamp=timestamp,
                source_ip=source_ip,
                threat_type=threat_type,
                severity=severity
            ).exists()

            if not exists:
                # Create new alert
                alert = Alert.objects.create(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    threat_type=threat_type,
                    severity=severity
                )
                count += 1

                # Desktop notification
                if alert.severity in ["CRITICAL", "HIGH"]:
                    notify_desktop(alert)

                # Email notification for CRITICAL alerts
                if alert.severity == "CRITICAL":
                    send_critical_email(alert)

    print(f"{count} new alerts created with ML classification ✅")

# --------------------- Entry Point ---------------------

if __name__ == "__main__":
    process_logs()
