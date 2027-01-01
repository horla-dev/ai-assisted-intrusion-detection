import requests

# Address of the Ollama chat API running on our Mac
OLLAMA_URL = "http://localhost:11434/api/chat"

# Security event we want the AI to examine
security_event = """
A server received 100 failed login attempts
from IP address 192.0.2.30 within 2 minutes.
"""

# Prepare the request for Qwen
payload = {
    "model": "qwen2.5:3b",
    "messages": [
        {
            "role": "system",
            "content": (
                "You are a cybersecurity analyst. "
                "Explain the evidence, possible threats, "
                "and uncertainty. Do not invent facts."
            )
        },
        {
            "role": "user",
            "content": (
                "Analyze this security event:\n"
                + security_event
            )
        }
    ],
    "stream": False
}

try:
    # Send our security evidence to Ollama
    response = requests.post(
        OLLAMA_URL,
        json=payload,
        timeout=120
    )

    # Check whether the API request succeeded
    response.raise_for_status()

    # Convert the JSON response to Python data
    result = response.json()

    # Extract the AI-generated explanation
    analysis = result["message"]["content"]

    print("\n=== LOCAL AI SECURITY ANALYSIS ===")
    print(analysis)

    # Show how many tokens Qwen processed
    print("\n=== TOKEN USAGE ===")
    print("Input tokens:", result.get("prompt_eval_count"))
    print("Output tokens:", result.get("eval_count"))

except requests.exceptions.RequestException as error:
    print("Could not communicate with Ollama:", error)

