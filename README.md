<div align="center">
  
# 🎯 IDORgun

**Advanced Automated IDOR & BOLA Vulnerability Testing Engine**

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Typer CLI](https://img.shields.io/badge/CLI-Typer-green.svg)](https://typer.tiangolo.com/)

[**Features**](#-key-features) • [**How It Works**](#-technical-depth-how-idorgun-works) • [**Installation**](#-installation) • [**Quick Start**](#-quick-start) • [**Architecture**](docs/ARCHITECTURE.md)

</div>

---

**IDORgun** is an advanced, automated CLI tool and testing engine specifically designed for discovering **Insecure Direct Object Reference (IDOR)** and **Broken Object Level Authorization (BOLA)** vulnerabilities in modern REST and GraphQL APIs.

At its core, IDORgun streamlines the tedious process of differential authorization testing. Instead of manually swapping tokens and checking response codes, IDORgun automates the generation of a multi-context testing matrix to discover **Horizontal** and **Vertical** privilege escalation vectors instantly. 

---

## ✨ Key Features

- **Traffic Ingestion**: Import raw HTTP traffic directly from **Burp Suite XML**, **HAR Files**, or **Postman Collections**.
- **Regex Object Discovery**: Automatically scans paths and bodies to identify resource identifiers (UUIDs, sequential integers) and converts them into testable templates.
- **Differential Analyzer**: Eliminates false positives by utilizing **Jaccard structural similarity** and string distance metrics rather than blindly trusting HTTP status codes.
- **Stateful Workflows**: Define multi-step actions (e.g., *Create -> Share -> Delete*) and test authorization across the entire chain.
- **Interactive REPL Shell**: Stay inside the tool to load projects, swap contexts, and explore APIs dynamically.
- **Bug Bounty Ready Reports**: Generate beautiful Markdown or JSON reports packed with exact diff metrics and raw HTTP evidence.
- **Plugin System**: Write custom Python detectors to scan responses for proprietary PII or secrets.

---

## 🧠 Technical Depth: How IDORgun Works

Unlike naive scanners that simply replay requests with different tokens and flag a vulnerability if they receive a `200 OK`, IDORgun mimics the methodology of a professional security researcher.

### 1. The Multi-Context Matrix
IDORgun allows you to define strict **Authentication Contexts** (e.g., `Alice`, `Bob`, `Admin`). When a target endpoint is discovered, IDORgun dynamically injects the appropriate tokens and replays the requests asynchronously across all defined contexts using a token-bucket rate limiter. 

### 2. Jaccard Structural Diffing
An API might intentionally return `200 OK` for an unauthorized user, but simply redact the data (e.g., `{"success": true, "data": []}`). Naive scanners flag this as an IDOR false positive.

IDORgun's `DifferentialAnalyzer` solves this by computing the **Jaccard similarity coefficient** of the JSON response structures. 
- If Alice and Bob both get a `200 OK`, but Bob's JSON structure only contains 10% of the keys that Alice's does, IDORgun correctly assumes Bob's data was redacted and drops the confidence score.
- If the similarity remains high (>85%), IDORgun flags a high-confidence BOLA vulnerability.

> 📖 **Read more:** For flowcharts and a deep dive into the architecture, check out the [Architecture Documentation](docs/ARCHITECTURE.md).

---

## 🚀 Installation

IDORgun uses `poetry` for dependency management. Ensure you have Python 3.10+ installed.

```bash
# Clone the repository
git clone https://github.com/saransh-jhariya/IDORgun.git
cd IDORgun

# Install dependencies via Poetry
poetry install

# Run the CLI
poetry run authbypass --help
```

---

## 🛠️ Quick Start

### 1. Import Traffic
Right-click your requests in Burp Suite, select **Save items (XML base64)**, and import them into IDORgun:
```bash
poetry run authbypass import burp --file traffic.xml --project my-project
```

### 2. Run Auto-Discovery
Scan the imported traffic to automatically find ID variables (UUIDs/Integers) and construct testing templates:
```bash
poetry run authbypass discover --project my-project
```

### 3. Generate & Test the Matrix
Unleash the engine to test all discovered endpoints across your defined user contexts:
```bash
poetry run authbypass matrix create --project my-project
```

### 4. Generate Reports
Export the findings to a beautifully formatted Markdown report for your client or Bug Bounty platform:
```bash
poetry run authbypass report --project my-project --format markdown --output ./report.md
```

### 5. Launch Interactive Mode
Prefer a manual approach? Launch the interactive REPL shell:
```bash
poetry run authbypass interactive
idorgun>> load my-project
idorgun (my-project | none)>> auth use admin
idorgun (my-project | admin)>> test endpoint GET /api/users/123/profile
```

---

## 🔒 Safety & Disclaimer

> **WARNING:** This tool is intended *only* for systems where the operator has explicit, legal authorization to test (e.g., authorized pentests, internal lab environments, or active bug bounty programs).

IDORgun includes safety mechanisms built-in:
- **Strict Scope Enforcement**: It will refuse to send requests to domains not explicitly whitelisted in `authbypass.yaml`.
- **Destructive Request Gates**: `DELETE` and `PUT` requests are blocked by default unless `destructive: true` is enabled in your configuration to prevent accidental data loss.
- **Local Storage**: All project data is stored locally in an encrypted SQLite database. 

Use responsibly.
