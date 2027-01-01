
import json
from pathlib import Path
from datetime import datetime, timezone

import requests

# Project folders
BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"

# Local LLM configuration
OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "qwen2.5:3b"

# Existing security reports
INPUT_FILES = {
    "intrusion_detection": "detection_results.json",
    "machine_learning": "anomaly_results.json",
    "zeek_correlation": "zeek_correlation.json"
}


def load_report(filename):
    """Load an existing JSON report."""

    path = REPORTS_DIR / filename

    if not path.is_file():
        raise FileNotFoundError(
            f"Required report not found: {path}"
        )

    with open(path, "r") as file:
        return json.load(file)


def analyze_with_llm(section, evidence, instructions):
    """Send one security component to Qwen."""

    system_prompt = (
        "You are a cybersecurity investigation assistant. "
        "Analyze only the supplied evidence. "
        "Do not invent facts, timestamps, or attack details. "
        "The data is synthetic and intended for testing. "
        "Do not claim that malicious activity is confirmed. "
        "Distinguish observations from possible explanations. "
        "Include uncertainty and recommended analyst actions. "
        "Require human review. "
        "Keep the analysis concise. "
        + instructions
    )

    user_prompt = {
        "section": section,
        "finding_count": len(evidence),
        "findings": evidence
    }

    payload = {
        "model": MODEL,
        "messages": [
            {
                "role": "system",
                "content": system_prompt
            },
            {
                "role": "user",
                "content": json.dumps(
                    user_prompt,
                    indent=2
                )
            }
        ],
        "stream": False,
        "options": {
            "num_predict": 700,
            "temperature": 0.1
        }
    }

    response = requests.post(
        OLLAMA_URL,
        json=payload,
        timeout=180
    )

    response.raise_for_status()
    result = response.json()

    return {
        "section": section,
        "analysis": result["message"]["content"],
        "input_tokens": result.get(
            "prompt_eval_count", 0
        ),
        "output_tokens": result.get(
            "eval_count", 0
        ),
        "done_reason": result.get("done_reason")
    }


def main():

    print("\n=== AI SECURITY INVESTIGATION ===")

    # Load all existing reports
    evidence = {}

    for component, filename in INPUT_FILES.items():

        evidence[component] = load_report(filename)

        print(f"Loaded: {filename}")

    # Extract intrusion detection findings
    intrusion_findings = evidence[
        "intrusion_detection"
    ]

    # Extract only anomalous ML observations
    anomaly_findings = [
        item
        for item in evidence["machine_learning"]
        if item["prediction"] == "anomaly"
    ]

    # Extract Zeek security findings
    zeek_findings = evidence[
        "zeek_correlation"
    ]["findings"]

    print("\n=== EVIDENCE SUMMARY ===")

    print(
        "Intrusion findings:",
        len(intrusion_findings)
    )

    print(
        "Machine learning anomalies:",
        len(anomaly_findings)
    )

    print(
        "Zeek findings:",
        len(zeek_findings)
    )

    # Request 1: Intrusion detection
    print("\nAnalyzing intrusion detection findings...")

    intrusion_result = analyze_with_llm(
        "Intrusion Detection",
        intrusion_findings,
        (
            "Analyze every supplied authentication finding. "
            "Include event ID, source IP, timestamp, "
            "failed attempts, detection type and rule ID. "
            "Preserve the existing severity. "
            "Explain why the detection was triggered. "
            "Do not report no findings when findings exist."
        )
    )

    # Request 2: Machine learning
    print("\nAnalyzing machine learning anomalies...")

    anomaly_result = analyze_with_llm(
        "Machine Learning Anomalies",
        anomaly_findings,
        (
            "Analyze each supplied anomaly individually. "
            "Include event ID, source IP, connections, "
            "unique ports, failed connections and score. "
            "A negative Isolation Forest decision score "
            "indicates an anomaly under the model threshold. "
            "The score is not a probability of an attack. "
            "Security severity is undetermined without "
            "additional evidence. "
            "Do not classify severity as high based on "
            "the anomaly score. "
            "Use at most 100 words per observation."
        )
    )

    # Request 3: Zeek correlation
    print("\nAnalyzing Zeek correlation findings...")

    zeek_result = analyze_with_llm(
        "Zeek Correlation",
        zeek_findings,
        (
            "Analyze each supplied Zeek finding once. "
            "Evidence UIDs identify supporting connections, "
            "not separate security findings. "
            "Do not create one finding per UID. "
            "Include source IP, destination IP, "
            "destination ports, timestamp and severity. "
            "Preserve the existing severity. "
            "Explain the possible port scan and uncertainty. "
            "Keep all supporting UIDs grouped together."
        )
    )

    # Collect the three independent AI responses
    results = [
        intrusion_result,
        anomaly_result,
        zeek_result
    ]

    # Combine AI analysis into one readable report
    combined_analysis = "\n\n".join(
        f"=== {result['section']} ===\n"
        f"{result['analysis']}"
        for result in results
    )

    # Calculate total token usage
    total_input_tokens = sum(
        result["input_tokens"]
        for result in results
    )

    total_output_tokens = sum(
        result["output_tokens"]
        for result in results
    )

    # Check whether any response was truncated
    truncated_sections = [
        result["section"]
        for result in results
        if result["done_reason"] == "length"
    ]

    # Preserve original evidence
    summary = {
        "data_classification": "Synthetic test data",

        "scenario_relationship": (
            "Independent examples; "
            "no common incident established"
        ),

        "intrusion_findings": intrusion_findings,

        "anomaly_findings": anomaly_findings,

        "zeek_findings": zeek_findings,

        "zeek_protocol_counts": {
            "connections": evidence["zeek_correlation"][
                "connection_records"
            ],
            "dns": evidence["zeek_correlation"][
                "dns_records"
            ],
            "http": evidence["zeek_correlation"][
                "http_records"
            ]
        }
    }

    # Create final structured investigation report
    final_report = {
        "report_type": (
            "AI-assisted security investigation"
        ),

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "model": MODEL,

        "runtime": "Ollama",

        "local_api": OLLAMA_URL,

        "data_classification": "Synthetic",

        "evidence_sources": INPUT_FILES,

        "evidence_summary": summary,

        "finding_counts": {
            "intrusion_detection": len(
                intrusion_findings
            ),
            "machine_learning": len(
                anomaly_findings
            ),
            "zeek_correlation": len(
                zeek_findings
            )
        },

        "analysis_method": (
            "Separate LLM requests for each "
            "security component"
        ),

        "individual_analyses": results,

        "llm_analysis": combined_analysis,

        "token_usage": {
            "input": total_input_tokens,
            "output": total_output_tokens
        },

        "truncated_sections": truncated_sections,

        "human_review_required": True
    }

    # Save the investigation report
    output_path = REPORTS_DIR / "ai_investigation.json"

    with open(output_path, "w") as file:
        json.dump(
            final_report,
            file,
            indent=4
        )

    # Display the final investigation
    print("\n=== AI INVESTIGATION COMPLETE ===")

    print(combined_analysis)

    print("\n=== INDIVIDUAL TOKEN USAGE ===")

    for result in results:

        print("\nSection:", result["section"])

        print(
            "Input tokens:",
            result["input_tokens"]
        )

        print(
            "Output tokens:",
            result["output_tokens"]
        )

        print(
            "Generation stop reason:",
            result["done_reason"]
        )

    print("\n=== TOTAL TOKEN USAGE ===")

    print("Input tokens:", total_input_tokens)

    print("Output tokens:", total_output_tokens)

    if truncated_sections:

        print(
            "\nWARNING: Truncated sections:",
            truncated_sections
        )

    else:

        print(
            "\nNo section reported reaching "
            "its output token limit."
        )

    print("\nHuman review required: Yes")

    print("\nReport saved to:", output_path)


if __name__ == "__main__":

    try:
        main()

    except (
        FileNotFoundError,
        ValueError,
        KeyError,
        requests.exceptions.RequestException
    ) as error:

        print("Investigation failed:", error)

        raise SystemExit(1)

