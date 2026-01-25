from logs.parser import parse_log
from detection.rules import check_rules
from alerts.alert_manager import create_alert

def process_line(line):
    log = parse_log(line)
    rule_alerts = check_rules(log)

    for alert in rule_alerts:
        create_alert(alert, log["ip"])
