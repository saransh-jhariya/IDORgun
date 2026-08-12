# AuthBypass CLI

**A specialized command-line tool for systematically identifying IDOR and BOLA vulnerabilities in web applications and APIs.**

Version: `1.0.0` · License: `MIT` · Language: `Python 3.11+`

---

## What It Does

AuthBypass CLI goes beyond simplistic ID-swapping scanners. It implements a deep authorization analysis methodology that:

1. **Maps** objects, workflows, and their relationships
2. **Understands** authorization boundaries (user, team, org, tenant)
3. **Tests** intelligently using differential comparison across auth contexts
4. **Validates** findings with high-confidence evidence before reporting

It is built for **authorized** bug bounty hunters, penetration testers, and security researchers who need to find genuine authorization failures — the kind automated scanners typically miss, especially across multi-step workflows.

## Key Features

- Object & workflow relationship mapping (parent-child, cross-references)
- Multi-session, multi-role differential testing (REST, GraphQL, gRPC)
- Workflow-level authorization tracking across create→read→update→delete cycles
- Confidence-scored findings (HIGH/MEDIUM/LOW) with false-positive analysis
- Evidence-rich reports in JSON, Markdown, HTML, and PDF — including bug bounty platform templates (HackerOne, Bugcrowd)
- Built-in scope enforcement, rate limiting, and audit logging

## Documentation

| Doc | Purpose |
|---|---|
| [`PRD.md`](./PRD.md) | Product requirements: objectives, functional & non-functional requirements, user stories, success metrics |
| [`FILESTACK.md`](./FILESTACK.md) | Tech stack, key libraries, and full project/directory structure |
| [`COMMANDS.md`](./COMMANDS.md) | Complete CLI command reference with examples |
| [`NAVIGATION.md`](./NAVIGATION.md) | Guide to this doc set — where to start based on what you're trying to do |

## Installation

```bash
# Using pip
pip install authbypass-cli

# Using poetry
poetry add authbypass-cli

# Using docker
docker pull authbypass/cli:latest

# From source
git clone https://github.com/authbypass/cli.git
cd cli
poetry install
```

## Quick Start

```bash
# Initialize a new project
authbypass init my-project --scope "*.example.com"

# Import traffic from Burp Suite
authbypass import burp --file traffic.xml --project my-project

# Define authentication contexts
authbypass auth add --name "user-alice" --token "Bearer eyJ..." --role user
authbypass auth add --name "user-bob" --token "Bearer eyJ..." --role user
authbypass auth add --name "admin" --token "Bearer eyJ..." --role admin

# Discover objects and relationships
authbypass discover --project my-project --depth 3

# Run authorization analysis
authbypass analyze --project my-project --contexts user-alice,user-bob,admin

# Generate report
authbypass report --project my-project --format html --output findings.html
```

See [`COMMANDS.md`](./COMMANDS.md) for the full command reference, including workflow testing, differential matrices, and interactive mode.

## Scope & Ethics

AuthBypass CLI is a testing tool, not a permission slip. Before pointing it at any target:

- Confirm you have **explicit written authorization** to test the target (bug bounty program scope, signed pentest agreement, or your own infrastructure).
- Start in **non-destructive / read-only mode** before enabling mutating tests.
- Respect defined scope boundaries and rate limits at all times.
- Use test accounts that don't hold real user data wherever possible.
- Follow the target program's responsible disclosure process for anything you find.

The tool includes scope enforcement, destructive-test confirmation prompts, rate-limit compliance, sensitive-data masking, and audit logging by design — but responsible use is on the operator.

## Success Metrics (v1.0 targets)

- False positive rate below 20%
- Average time-to-finding reduced by 60% vs. manual testing
- Detection of workflow-level IDORs missed by ~90% of automated tools
- User satisfaction rating > 4.5/5

## License

MIT
