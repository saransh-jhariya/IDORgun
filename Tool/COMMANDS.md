# Command Reference

Full CLI reference for AuthBypass CLI, grouped by task.

---

## Installation

```bash
pip install authbypass-cli          # pip
poetry add authbypass-cli           # poetry
docker pull authbypass/cli:latest   # docker

# from source
git clone https://github.com/authbypass/cli.git
cd cli
poetry install
```

## Project Setup

```bash
# Initialize a new project with a scope
authbypass init my-project --scope "*.example.com"

# Import traffic
authbypass import burp --file traffic.xml --project my-project
authbypass import har --file traffic.har --project my-project
authbypass import postman --file collection.json --project my-project

# Validate configuration
authbypass config validate
```

## Authentication Contexts

```bash
# Add auth contexts for different roles/users
authbypass auth add --name "user-alice" --token "Bearer eyJ..." --role user
authbypass auth add --name "user-bob" --token "Bearer eyJ..." --role user
authbypass auth add --name "admin" --token "Bearer eyJ..." --role admin

# Test that a context authenticates correctly
authbypass auth test --context customer-alice
```

## Discovery & Analysis

```bash
# Discover objects and relationships
authbypass discover --project my-project --depth 3

# Run authorization analysis across contexts
authbypass analyze --project my-project --contexts user-alice,user-bob,admin
```

## Endpoint Testing

```bash
# Test a specific endpoint across multiple user contexts and parameter values
authbypass test endpoint \
  --method GET \
  --url "https://api.example.com/users/{user_id}/documents/{doc_id}" \
  --param user_id:100,101,102 \
  --param doc_id:500,501,502 \
  --contexts user-alice,user-bob \
  --compare responses \
  --detect-sensitive-data
```

## Workflow Testing

```bash
# Define a multi-step workflow
authbypass workflow create "share-document" \
  --step "create:POST /api/documents" \
  --step "share:POST /api/documents/{doc_id}/share" \
  --step "access:GET /api/shared/{share_token}" \
  --step "delete:DELETE /api/documents/{doc_id}"

# Test authorization at each step, tracking objects across the flow
authbypass workflow test "share-document" \
  --contexts user-alice,user-bob \
  --track-objects document_id,share_token
```

## Differential Testing Matrix

```bash
# Build a full object x operation x context test matrix
authbypass matrix create \
  --objects "orders:1001,1002,1003" \
  --operations "GET,PUT,DELETE" \
  --contexts "user-alice,user-bob,admin" \
  --endpoint "/api/orders/{order_id}" \
  --compare-all \
  --output matrix.csv
```

## Reporting

```bash
# Generate a report from project findings
authbypass report --project my-project --format html --output findings.html

# Other formats: json, markdown, pdf
```

## Interactive Mode

```bash
authbypass interactive
```

Inside the interactive shell:

```
>> load project my-project
>> auth use customer-alice
>> discover endpoints --recent
>> test endpoint GET /api/users/123/profile --compare-with customer-bob
>> analyze finding --id 42
>> report generate --format markdown
```

## Debugging & Monitoring

```bash
# Verbose logging for any command
authbypass --verbose test endpoint ...

# Inspect a specific captured request
authbypass debug request --id 1234 --show-headers --show-body

# Check current rate-limit status for a project
authbypass monitor rate-limits --project my-project
```

## Custom Detectors & Plugins

Custom sensitive-data detectors subclass `SensitiveDataDetector`:

```python
# custom_detector.py
from authbypass.detectors import SensitiveDataDetector

class CustomPIIDetector(SensitiveDataDetector):
    def detect(self, response) -> List[Finding]:
        findings = []
        if "social_security" in response.text:
            findings.append(Finding(
                type="SSN",
                confidence="high",
                location=response.url
            ))
        return findings
```

Register it via config or CLI:

```bash
authbypass detector add --plugin custom_detector.py
```

---

## Configuration Reference (`authbypass.yaml`)

```yaml
project:
  name: "E-Commerce API Testing"
  scope:
    - "https://api.shop.example.com/*"
    - "https://admin.shop.example.com/*"
  exclude:
    - "https://api.shop.example.com/health"
    - "https://api.shop.example.com/public/*"

authentication:
  contexts:
    - name: "customer-alice"
      type: bearer
      token: "${ALICE_TOKEN}"
      role: customer
    - name: "customer-bob"
      type: bearer
      token: "${BOB_TOKEN}"
      role: customer
    - name: "admin"
      type: cookie
      value: "session=${ADMIN_SESSION}"
      role: admin

testing:
  sensitivity: high  # low, medium, high
  max_concurrent: 10
  rate_limit: 60  # requests per minute
  destructive: false  # Disallow DELETE/PUT by default
  compare:
    status_codes: true
    response_body: true
    response_length: true
    response_headers: true
    timing: true

detection:
  sensitive_data:
    - pattern: "\\b\\d{16}\\b"  # Credit card
      type: financial
    - pattern: "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Z|a-z]{2,}\\b"  # Email
      type: pii
    - pattern: "password|secret|token|key"
      type: credentials
      case_sensitive: false

reporting:
  formats: [json, markdown, html]
  templates:
    finding: "hackerone"  # hackerone, bugcrowd, custom
  output_dir: "./reports"
  mask_sensitive: true
  confidence_threshold: medium  # Only report medium/high confidence

plugins:
  enabled:
    - jwt-analyzer
    - graphql-scanner
    - swagger-parser
  custom:
    - path: "./plugins/custom_checks.py"
```

---

## Quick Reference Table

| Command | Purpose |
|---|---|
| `authbypass init` | Create a new project with scope |
| `authbypass import {burp\|har\|postman}` | Import captured traffic |
| `authbypass auth add` | Register an auth context |
| `authbypass auth test` | Verify an auth context works |
| `authbypass discover` | Map objects and relationships |
| `authbypass analyze` | Run authorization analysis |
| `authbypass test endpoint` | Test a single endpoint across contexts |
| `authbypass workflow create` / `test` | Define and test multi-step workflows |
| `authbypass matrix create` | Run a full differential test matrix |
| `authbypass report` | Generate a findings report |
| `authbypass interactive` | Start an interactive testing session |
| `authbypass debug request` | Inspect a captured request/response |
| `authbypass monitor rate-limits` | Check current rate-limit usage |
| `authbypass config validate` | Validate `authbypass.yaml` |
| `authbypass detector add` | Register a custom detector plugin |
