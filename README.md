![Demo](assets/IMG_5475.gif)






# 🕸️ S1MPLE: Advanced Recon Intelligence Engine

```text
  __________.__              .__
 /   _____/|__| _____ ______ |  |   ____
 \_____  \ |  |/     \____ \|  | _/ __ \
 /        \|  |  Y Y  \  |_> >  |_\  ___/
/_______  /|__|__|_|  /   __/|____/\___  >
        \/          \/|__|             \/
```
**Stop Probing. Start Uncovering.**

**S1MPLE** is a professional-grade reconnaissance suite designed for Bug Bounty Hunters and Red Teamers. Unlike standard probers that simply return status codes, S1MPLE performs deep-tissue infrastructure analysis to answer: *"Who owns this?", "What is the hidden tech stack?", and "How are these assets interconnected?"*

---

## 🚀 Pro-Level Features

*   **⚡ Ultra-Fast Engine**: Built on `httpx` and `asyncio` for maximum concurrent throughput.
*   **🧬 Infrastructure DNA (v3)**: A weighted fingerprinting engine that identifies WAFs, CDNs, and Frameworks with high confidence.
*   **🔓 403/401 Bypass Engine**: Automated logic to attempt access bypasses using header injection and path fuzzing techniques.
*   **☁️ Cloud Infrastructure Mapping**: Automatically discovers and checks for associated S3 buckets, Azure Blobs, and Google Storage exposure.
*   **📡 Multi-Source Passive Recon**: Aggregates subdomains from `crt.sh`, `HackerTarget`, and `AlienVault OTX` in seconds.
*   **🔐 Secret Harvester**: High-entropy extraction of AWS keys, GitHub PATs, Stripe keys, and more.
*   **📸 Visual Recon & pHash**: Perceptual hashing to detect visually identical clones or dev/staging environments.
*   **📊 Interactive D3.js Graph**: A fully interactive visualization of your target's infrastructure relationships.

---

## 🛠️ Installation

```bash
# Clone and enter the repo
git clone https://github.com/karimfayadd/s1mple.git
cd s1mple

# Install requirements
pip install -r requirements.txt

# Setup headless browser
playwright install chromium
```

---

## 🎯 Master Usage

### 1. The "Master Scan" (Auto-Pilot)
Automatically discover subdomains, probe, screenshot, and map infrastructure.

```bash
python s1mple.py -u example.com -sub
```

### 2. High-Signal Filtering (httpx Style)
Search for specific responses using word counts, line counts, or regex.

```bash
# Find targets with a specific word count and 200 OK
python s1mple.py -l targets.txt -mc 200 -mw 452

# Search for specific keywords in the response body
python s1mple.py -u target.com -mr "internal-api-v1"
```

### 3. Intelligence Analysis
Pivot through your local intelligence database to find similar assets or historical changes.

```bash
# Find assets in DB that share infrastructure with target
python s1mple.py -find-similar staging.company.com

# Export the interactive relationship graph
python s1mple.py -og infrastructure_map.html
```

---

## ⌨️ Command Line Arguments

| Flag | Description |
| :--- | :--- |
| `-u, --target` | Target host(s) to probe |
| `-l, --list` | File containing list of targets |
| `-sub` | Enable multi-source passive subdomain discovery |
| `-t, --threads` | Number of threads (default: 50) |
| `-mc / -fc` | Match or Filter by Status Code |
| `-mw / -ml / -mr` | Match by Word count, Line count, or Regex |
| `-ss` | Capture full-page visual proof |
| `-es` | Extract high-entropy secrets and keys |
| `-og` | Generate the D3.js interactive report |

---

> "S1MPLE turns the 'What' into 'Why'. It is the bridge between discovery and exploitation."

Developed by **Karim Fayad**
*Advanced Recon Intelligence Engine*
