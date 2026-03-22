import os
import sys
import django
import joblib
from datetime import datetime
from django.utils import timezone

# Setup Django environment
sys.path.append(os.path.dirname(os.path.dirname(__file__)))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "app.settings")
django.setup()

from dashboard.models import Alert

# Optional: Email notifications
from django.core.mail import send_mail
from django.conf import settings

# Optional: Desktop notifications
try:
    from plyer import notification
    DESKTOP_NOTIFY = True
except ImportError:
    DESKTOP_NOTIFY = False
    
def notify_desktop(alert):
    if notification and alert.severity in ["CRITICAL", "HIGH"]:
        notification.notify(
            title=f"Critical Threat: {alert.threat_type}",
            message=f"IP: {alert.source_ip}\nSeverity: {alert.severity}",
            timeout=10
        )

# Config
BASE_DIR = os.path.dirname(os.path.dirname(__file__))
LOG_FILE = os.path.join(BASE_DIR, "security.log")

MODEL_PATH = os.path.join(os.path.dirname(__file__), "ml_model", "malware_model.joblib")

# Load ML model
clf = joblib.load(MODEL_PATH)

# Feature extractor
import pandas as pd

def extract_features(event, severity):
    severity_map = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    data = pd.DataFrame([{
        "event_len": len(event),
        "severity_code": severity_map.get(severity, 0)
    }])
    data = data[['event_len', 'severity_code']]  # order must match model
    return data



# Parse a single log line
# Parse a single log line
def parse_line(line):
    try:
        # Split by '|' and remove extra spaces
        parts = [x.strip() for x in line.split('|')]
        
        # Make sure we have exactly 4 fields
        if len(parts) != 4:
            print("Skipping malformed line:", line)
            return None

        # Parse timestamp and make it timezone-aware
        timestamp = datetime.strptime(parts[0], "%Y-%m-%d %H:%M:%S.%f")
        timestamp = timezone.make_aware(timestamp)

        # Extract other fields
        source_ip = parts[1]
        event_text = parts[2]
        severity = parts[3]

        # Map features exactly as used in the model
        feature_map = {
            "severity_code": {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}.get(severity, 0),
            "event_len": len(event_text)
        }
        features = pd.DataFrame([feature_map])

        # Predict threat type
        predicted_threat = clf.predict(features)[0]

        return timestamp, source_ip, predicted_threat, severity

    except Exception as e:
        print("Parse failed:", e)
        return None


# Send email for critical alerts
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

# Desktop notification for critical alerts
def notify_desktop(alert):
    if DESKTOP_NOTIFY and alert.severity in ["CRITICAL", "HIGH"]:
        notification.notify(
            title=f"Critical Threat: {alert.threat_type}",
            message=f"IP: {alert.source_ip}\nSeverity: {alert.severity}",
            timeout=10
        )

# Process the logs
def process_logs():
    if not os.path.exists(LOG_FILE):
        print("No security.log found.")
        return

    with open(LOG_FILE, "r") as f:
        lines = f.readlines()

    count = 0
    for line in lines:
        parsed = parse_line(line)
        if parsed:
            timestamp, source_ip, threat_type, severity = parsed
            exists = Alert.objects.filter(
                timestamp=timestamp,
                source_ip=source_ip,
                threat_type=threat_type,
                severity=severity
            ).exists()
            print(exists)
            if  exists:
                alert = Alert.objects.create(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    threat_type=threat_type,
                    severity=severity
                )
                count += 1
                # Call desktop notification for critical/high alerts
                if alert.severity in ["CRITICAL", "HIGH"]:
                    notify_desktop(alert)

                # Send notifications for critical/high alerts
                if severity in ["CRITICAL", "HIGH"]:
                    send_critical_email(alert)
                    notify_desktop(alert)
    print("Reading from:", LOG_FILE)
    print("Lines found:", len(lines))

    print(f"{count} new alerts created with ML classification ✅")

if __name__ == "__main__":
    process_logs()
