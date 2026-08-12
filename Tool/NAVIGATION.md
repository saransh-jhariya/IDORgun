# Navigation

A map of the AuthBypass CLI documentation set — what's in each file and where to go depending on what you're trying to do.

## Doc Set

| File | Contents |
|---|---|
| [`README.md`](./README.md) | Project overview, features, install, quick start, ethics/scope notice |
| [`PRD.md`](./PRD.md) | Product requirements: objectives, FR-1 through FR-8, NFRs, user stories, success metrics |
| [`FILESTACK.md`](./FILESTACK.md) | Tech stack, key libraries, dev tooling, full project directory structure |
| [`COMMANDS.md`](./COMMANDS.md) | Every CLI command with examples, plus the full `authbypass.yaml` config reference |
| `NAVIGATION.md` | This file |

## Where to Start, By Role

**I just want to run the tool**
`README.md` → Installation → Quick Start, then keep `COMMANDS.md` open as a reference while you work.

**I'm setting up a new test project**
`COMMANDS.md` → *Project Setup* → *Authentication Contexts* → *Discovery & Analysis`, in that order — this mirrors the actual workflow (init → import traffic → add auth contexts → discover → analyze).

**I want to test a specific endpoint or workflow**
`COMMANDS.md` → *Endpoint Testing* for single-endpoint IDOR checks, or *Workflow Testing* for multi-step flows (e.g., create → share → access → delete).

**I'm building or extending the tool**
`FILESTACK.md` for the module layout and where logic lives (`core/`, `analyzers/`, `detectors/`, `reporters/`, `importers/`), then `PRD.md` for the functional requirements each module maps to.

**I'm deciding whether/how to scope a testing engagement**
`README.md` → *Scope & Ethics*, then `PRD.md` → *FR-8: Safety & Ethics* for the specific mechanisms (scope enforcement, destructive-test confirmation, audit logging, rate-limit compliance).

**I want to write a custom detector or plugin**
`COMMANDS.md` → *Custom Detectors & Plugins*, then `FILESTACK.md` → `plugins/` and `detectors/` for where that code lives in the project.

**I'm writing up a finding**
`COMMANDS.md` → *Reporting* for report generation commands and the config's `reporting` block (formats, templates, confidence threshold).

## Requirement Traceability

Each functional requirement in `PRD.md` maps to a concrete area of the tool:

| PRD Section | Where It Lives |
|---|---|
| FR-1 Project Initialization | `authbypass/importers/`, `authbypass init` / `import` commands |
| FR-2 Object & Workflow Mapping | `authbypass/core/discovery.py`, `authbypass discover` |
| FR-3 Authorization Model Discovery | `authbypass/analyzers/authorization.py`, `authbypass analyze` |
| FR-4 Intelligent Testing Engine | `authbypass/core/engine.py`, `authbypass test` / `matrix` |
| FR-5 Workflow Analysis | `authbypass/analyzers/workflow.py`, `authbypass workflow` |
| FR-6 Evidence Collection | `authbypass/utils/compare.py`, `authbypass/utils/storage.py` |
| FR-7 Reporting | `authbypass/reporters/`, `authbypass report` |
| FR-8 Safety & Ethics | Config `testing.destructive`, `testing.rate_limit`, audit logging across the engine |
