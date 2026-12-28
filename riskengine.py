def calculate_risk(event, anomaly_score):

    risk = anomaly_score

    failed_attempts = int(event.get("failed_attempts", 0))
    request_count = int(event.get("request_count", 0))

    if failed_attempts >= 5:
        risk += 15

    if failed_attempts >= 10:
        risk += 10

    if request_count >= 100:
        risk += 10

    event_type = str(event.get("event_type", "")).lower()

    if event_type in ["brute_force", "malware", "data_exfiltration"]:
        risk += 20

    risk = min(risk, 100)

    if risk >= 80:
        severity = "CRITICAL"
    elif risk >= 60:
        severity = "HIGH"
    elif risk >= 35:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return round(risk, 2), severity