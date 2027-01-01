# AI-Assisted Intrusion Detection and Automated Security Investigation

![Python](https://img.shields.io/badge/Python-3.13-blue) ![ML](https://img.shields.io/badge/ML-Isolation%20Forest-orange) ![Zeek](https://img.shields.io/badge/Network-Zeek-blue) ![AI](https://img.shields.io/badge/Local%20AI-Qwen%202.5-purple) ![Automation](https://img.shields.io/badge/Automation-n8n-red)

## Overview

A locally hosted cybersecurity investigation prototype that combines rule-based intrusion detection, machine-learning anomaly detection, network evidence correlation and LLM-assisted analysis. The system preserves original evidence, generates structured investigation reports and supports human analyst review. It does not automatically remediate threats.

## Architecture

```mermaid
flowchart TD
 A[Authentication JSON] --> B[Rule-based detection]
 C[Network CSV] --> D[Isolation Forest]
 E[Synthetic PCAP] --> F[Zeek logs and Python correlation]
 B --> G[Detection reports]
 D --> G
 F --> G
 G --> H[Python investigation pipeline]
 U[HTTP client] --> N[n8n webhook]
 N --> I[Flask API]
 I --> H
 H -->|Three sequential requests| Q[Ollama / Qwen 2.5 3B]
 Q --> H
 H --> R[Combined JSON report]
 R --> I
 I --> S[n8n response]
 S --> U
 R --> V[Human analyst review]
```

The detection scripts generate reports independently. The webhook analyzes existing reports; it is not a continuous live detection service.

## Technology stack

| Technology | Purpose |
|---|---|
| Python 3.13.1 | Detection, correlation and orchestration |
| Scikit-learn / Isolation Forest | Unsupervised anomaly detection |
| Pandas / NumPy | Dataset processing |
| Scapy / Zeek | Synthetic packet generation and network analysis |
| Ollama / qwen2.5:3b | Local AI interpretation |
| Requests / Flask | HTTP communication and REST API |
| Node.js 24 / n8n 2.49.9 | Workflow automation |

## Repository structure

```text
.
├── automation/
│   ├── AI-Security-Investigation-Workflow.json
│   ├── package.json
│   └── package-lock.json
├── data/
│   ├── auth_events.json
│   ├── normal_training.csv
│   ├── network_activity.csv
│   ├── pcap/
│   └── zeek/
├── reports/
├── anomaly_detection.py
├── generate_dataset.py
├── generate_pcap.py
├── intrusion_detection.py
├── investigation_api.py
├── investigation_pipeline.py
├── local_llm.py
├── zeek_correlation.py
└── requirements.txt
```

## Getting started

Tested on macOS with an Apple Silicon MacBook. Install Python 3.13, Homebrew, Ollama and Git first. Review dependency advisories before installing; this is a local research prototype, not a production deployment.

```bash
git clone https://github.com/horla-dev/ai-assisted-intrusion-detection.git
cd ai-assisted-intrusion-detection
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
brew install zeek node@24
open -a Ollama
ollama pull qwen2.5:3b
curl http://localhost:11434
```

### Generate detection reports

The repository includes synthetic inputs. From the project root with the virtual environment active:

```bash
python intrusion_detection.py
python anomaly_detection.py
python zeek_correlation.py
```

To regenerate the synthetic PCAP and Zeek logs if needed:

```bash
python generate_pcap.py
(cd data/zeek && zeek -C -r ../pcap/sample_traffic.pcap LogAscii::use_json=T)
python zeek_correlation.py
```

### Run the AI investigation directly

```bash
python investigation_pipeline.py
python -m json.tool reports/ai_investigation.json
```

### Start Flask (separate terminal)

From the repository root:

```bash
source .venv/bin/activate
python investigation_api.py
```

Keep Flask running. In another terminal:

```bash
curl -i http://127.0.0.1:5000/health
```

### Start n8n (separate terminal)

From the repository root:

```bash
cd automation
export PATH="/opt/homebrew/opt/node@24/bin:$PATH"
npm ci
N8N_LISTEN_ADDRESS=127.0.0.1 npx --no-install n8n start
```

Open http://127.0.0.1:5678 and import `AI-Security-Investigation-Workflow.json`. Verify that the HTTP Request node uses POST `http://127.0.0.1:5000/investigate` and that the webhook uses the Respond to Webhook node. Click Execute workflow or Listen for test event, then send the request from another terminal:

```bash
time curl -i --max-time 300 -X POST \
  http://127.0.0.1:5678/webhook-test/security-investigation \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"synthetic-demo"}'
```

Keep Ollama, Flask and n8n running. The test webhook must be listening before sending the request. The final Flask subprocess timeout was 600 seconds; check the imported n8n HTTP timeout separately. A fresh installation on another machine has not been validated.

## Experimental results

| Component | Test observations | Expected positives | Detected positives | Result |
|---|---:|---:|---:|---|
| Authentication detection | 3 | 1 | 1 | 3/3 correct |
| Isolation Forest | 6 | 3 | 3 | 6/6 correct |
| Zeek correlation | 9 connection records | 1 scan finding | 1 | Expected finding recovered |

The authentication and ML tests each achieved 100% accuracy, precision, recall and F1 on their small synthetic test sets. These results do not establish production detection accuracy.

| Integration test | Observed duration | Output tokens |
|---|---:|---:|
| Direct Python | 112.74 s | 1,209 |
| Flask API | 65.88 s | 976 |
| n8n end-to-end | Approximately 180 s | 1,041 |

These are individual observed runs, not controlled latency benchmarks.

## AI evaluation and human verification

The final pipeline uses task decomposition: separate LLM requests for authentication findings, ML anomalies and Zeek findings. Each request uses a 700-output-token limit and temperature 0.1. In the evaluated final direct run, all three sections completed without truncation. Earlier combined requests omitted findings or were truncated. Multiple settings changed between versions, so the improvement cannot be attributed solely to decomposition.

A verified AI error illustrates why human review matters: Qwen described multiple destination IPs, but the original Zeek records showed one destination IP (198.51.100.30) and seven destination ports. The report preserves connection UIDs for verification. A possible scan does not prove malicious intent.

## Troubleshooting

- `python: command not found`: activate `.venv` from the repository root.
- Flask returns AirTunes 403: keep Flask running in a separate terminal; check port 5000 with `lsof -nP -iTCP:5000 -sTCP:LISTEN`. If a conflict persists, use another port and update the n8n URL accordingly.
- n8n connection refused: verify the server is running on port 5678.
- Unknown webhook: activate the test listener before sending the request.
- Slow inference: close unnecessary applications and test Python and Flask independently before retrying n8n.

## Security and limitations

- Synthetic inputs use documentation IP ranges; no production traffic is required.
- AI output can omit evidence or contain factual errors. Human review is required.
- Small datasets and static reports limit generalizability.
- Local hardware limits inference performance.
- Flask development server and local n8n configuration are not production hardened.
- npm dependency vulnerabilities were reported during development and were not fully remediated or assessed for exploitability. Keep services local and review advisories before use.

## Future improvements

Automated evidence validation, larger independent evaluation datasets, structured AI output validation, stronger API authentication and dependency remediation.

## References

- [Isolation Forest — scikit-learn](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- [Zeek documentation](https://docs.zeek.org/)
- [Scapy documentation](https://scapy.readthedocs.io/)
- [Ollama Qwen 2.5](https://ollama.com/library/qwen2.5)
- [Flask documentation](https://flask.palletsprojects.com/)
- [n8n documentation](https://docs.n8n.io/)
- [RFC 5737 — Documentation IP ranges](https://www.rfc-editor.org/rfc/rfc5737)
