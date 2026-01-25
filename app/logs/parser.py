def parse_log(line):
    parts = line.strip().split("|")
    return {
        "timestamp": parts[0].strip(),
        "ip": parts[1].strip(),
        "event": parts[2].strip(),
        "severity": parts[3].strip()
    }
