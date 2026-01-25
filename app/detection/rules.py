from collections import defaultdict

failed_attempts = defaultdict(int)

def check_rules(log):
    alerts = []

    if "Failed login" in log["event"]:
        failed_attempts[log["ip"]] += 1

        if failed_attempts[log["ip"]] > 5:
            alerts.append("Brute Force Attack")

    if "unknown file upload" in log["event"]:
        alerts.append("Suspicious File Upload")

    return alerts
