# AEGIS — AI Network Reconnaissance Tool

An AI-augmented network scanner that combines python-nmap scanning with LLM-powered device classification (Groq/Llama 3.3 70B) for automated asset discovery and risk assessment.

## Features

- **Hybrid scanning** — ARP ping, TCP SYN/ACK, and ARP cache analysis to detect both active and recently-seen devices
- **AI classification** — Groq API (Llama 3.3 70B) automatically identifies device types and assigns risk levels from scan data
- **Vulnerability auditing** — Nmap NSE scripts surface known CVEs on open ports
- **Two modes:**
  - `scanner.py` — fast subnet scan with AI device classification
  - `assistant.py` — interactive conversational interface with standard and audit scan modes, Markdown report generation

## Setup

```bash
pip install -r requirements.txt
```

Create a `.env` file in the project root:

```
GROQ_API_KEY=your_key_here
```

## Usage

```bash
# Basic scan (auto-detects local subnet)
sudo python3 scanner.py

# Specify target subnet
sudo python3 scanner.py 192.168.1.0/24

# Interactive assistant mode
sudo python3 assistant.py
# Then type: scan, audit, or ask questions about the results
```

> Requires root/sudo for ARP scanning. Run in an environment you are authorised to scan.

## Stack

- Python, python-nmap, Groq API, Rich
