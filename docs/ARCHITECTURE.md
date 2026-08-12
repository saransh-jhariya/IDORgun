# IDORgun Architecture & Overview

**IDORgun** is a sophisticated, automated testing engine designed to discover Insecure Direct Object Reference (IDOR) and Broken Object Level Authorization (BOLA) vulnerabilities in modern APIs. This document explains the project from the ground up, detailing its architecture, workflows, and core features.

---

## 1. What is IDOR / BOLA?
An **Insecure Direct Object Reference (IDOR)** occurs when an application provides direct access to objects based on user-supplied input without proper authorization checks. 
- **Horizontal Escalation:** User Alice modifies a URL parameter (e.g., `?user_id=Bob`) to view User Bob's private data.
- **Vertical Escalation:** A standard user modifies an ID to access admin-only functions.

IDORgun automates the detection of these flaws by replaying traffic across multiple user contexts and structurally comparing the responses.

---

## 2. Feature Mind Map

Below is a conceptual mind map of the capabilities built into IDORgun.

```mermaid
mindmap
  root((IDORgun))
    Data Ingestion
      Burp Suite XML
      HAR Files
      Postman Collections
    Core Engine
      Regex Object Discovery
      Multi-Context Matrix
      Async HTTP Client
      Token Bucket Rate Limiter
    Analysis
      Jaccard Body Similarity
      JSON Structure Diffing
      Horizontal Escalation Detection
      Vertical Escalation Detection
    Reporting & UI
      Markdown / JSON Exports
      Typer CLI
      Interactive REPL Shell
      Custom Python Plugins
```

---

## 3. High-Level Data Flow

The testing process in IDORgun operates as an automated pipeline. Traffic is imported, parameters are discovered, tests are orchestrated, and findings are generated.

```mermaid
flowchart TD
    A[Raw HTTP Traffic\nBurp/HAR/Postman] -->|Import Module| B(SQLite Project Store)
    B --> C{Object Discovery}
    C -->|Identify UUIDs/Integers| D[URL Templates & Tracked Objects]
    D --> E[Testing Engine Matrix]
    
    subgraph Testing Phase
        E -->|Context A: Alice| F[HTTP Request]
        E -->|Context B: Bob| G[HTTP Request]
        E -->|Context C: Admin| H[HTTP Request]
    end
    
    F --> I[Differential Analyzer]
    G --> I
    H --> I
    
    I -->|Jaccard Similarity < Threshold\nStatus Code Match| J{IDOR Detected?}
    J -->|Yes| K[Save Finding to DB]
    J -->|No| L[Discard]
    
    K --> M[Report Generator]
    M --> N((Markdown / JSON Report))
```

---

## 4. Core Modules Explained

### 4.1 Traffic Importers (`authbypass/importers/`)
Instead of manually typing out every API request you want to test, IDORgun parses exported traffic from Burp Suite (`.xml`), Chrome DevTools (`.har`), or Postman (`.json`). It converts these into internal `CapturedRequest` and `CapturedResponse` Pydantic models and saves them to SQLite.

### 4.2 Object Discovery (`authbypass/core/discovery.py`)
To test for IDOR, the tool needs to know *what* to manipulate. The `ObjectDiscoverer` scans the URLs of the imported traffic using Regex heuristics to find standard identifiers (like UUIDv4s or isolated integers). It transforms hardcoded URLs (e.g., `/api/users/123/posts`) into dynamic templates (e.g., `/api/users/{param_1}/posts`).

### 4.3 Testing Engine (`authbypass/core/engine.py`)
This is the HTTP powerhouse. It takes an endpoint template, injects the authentication tokens defined in your `authbypass.yaml` config (e.g., Bearer tokens for Alice and Bob), and fires asynchronous concurrent requests using `httpx`. It ensures safety via a strict domain-scope checker and a token-bucket rate limiter.

### 4.4 Differential Analyzer (`authbypass/analyzers/differential.py` & `compare.py`)
This module is what sets IDORgun apart from naive scanners. When Alice and Bob both request Alice's private document, the analyzer compares the two HTTP responses. 
- A naive scanner just checks if Bob got a `200 OK`. 
- IDORgun calculates the **Jaccard structural similarity** and string distance of the JSON bodies. If the app returns a `200 OK` for Bob but with an empty `{ "data": [] }` payload, IDORgun knows the similarity is low and correctly ignores it (preventing a false positive). If the similarity is high, an IDOR is flagged.

### 4.5 Interactive Shell (`authbypass/interactive.py`)
An exploratory `cmd.Cmd` REPL (Read-Eval-Print Loop) environment. Security researchers can stay inside the tool to load projects, switch contexts, and manually test endpoints without typing repetitive bash commands.

### 4.6 Workflows & Plugins
- **Workflows (`workflow.py`):** Execute stateful, multi-step scenarios (e.g., Create Document -> Share Document -> Delete Document).
- **Plugins (`detectors/sensitive_data.py`):** Extend the engine by writing custom Python classes that scan responses for proprietary PII or secrets.
