from datetime import datetime

alerts_db = []

def create_alert(alert_type, ip):
    alert = {
        "time": datetime.now(),
        "type": alert_type,
        "ip": ip,
        "status": "OPEN"
    }

    alerts_db.append(alert)
    return alert
