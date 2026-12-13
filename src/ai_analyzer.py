from log_analyzer import analyze_logs
from detection_engine import detect_suspicious_activity


def prepare_ai_prompt(alerts):
    """Prepare a structured prompt for an AI assistant."""

    prompt = """
You are a beginner-friendly cybersecurity analyst.

Analyze the following security alerts.
For each alert:
1. Explain what the event means.
2. Describe why it may be important.
3. Suggest a safe defensive recommendation.
4. Do not claim an IP address is malicious without evidence.

Security Alerts:
"""

    for alert in alerts:
        prompt += f"\n{alert}\n"

    return prompt


def main():
    records = analyze_logs()
    alerts = detect_suspicious_activity(records)

    if not alerts:
        print("No suspicious activity detected.")
        return

    print("AI ANALYSIS MODULE")
    print("------------------")
    print("Alerts found:", len(alerts))

    prompt = prepare_ai_prompt(alerts)

    print("\nPrepared prompt for AI analysis:")
    print(prompt)

    print("\nOffline fallback:")
    print("The detection engine identified events that may need review.")
    print("These alerts are not proof of malicious activity.")
    print("A human analyst should review the events before taking action.")


if __name__ == "__main__":
    main()