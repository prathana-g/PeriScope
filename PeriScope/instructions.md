---

# INSTRUCTION.md

## Unified Attack Surface Management Platform

**Tech Stack:** React.js, FastAPI, Celery, Redis, MongoDB

---

## 1. Purpose

This document guides GitHub Copilot and AI coding agents to generate architecturally correct, safe, and consistent code for this project.

All generated code must respect:

* Asynchronous execution model
* Strict service-layer separation
* Celery-based task orchestration
* Centralized MongoDB access
* Standardized tool wrapper contracts
* Scan lifecycle integrity

If uncertain, generate minimal safe scaffolding and add TODO comments instead of guessing.

---

## 2. System Architecture

The system follows this flow:

React Frontend
→ FastAPI API Layer
→ Service Layer
→ Celery Task Dispatcher
→ Tool Wrappers
→ MongoDB

All reconnaissance and long-running operations must execute asynchronously through Celery.

---

## 3. Backend Structure

Expected directory layout:

```
backend/
├── main.py
├── config.py
├── celery_app.py
│
├── api/v1/
│   └── scan_routes.py
│
├── services/
│   └── scan_service.py
│
├── models/
│   ├── scan_model.py
│   └── asset_model.py
│
├── tasks/
│   └── recon_tasks.py
│
├── tools/
│   ├── subdomain_tools.py
│   ├── port_tools.py
│   ├── vuln_tools.py
│   └── web_tools.py
│
└── utils/
    ├── db.py
    └── helpers.py
```

Copilot must preserve this separation of concerns.

---

## 4. Architectural Rules (Do Not Violate)

### 4.1 API Routes Must Be Thin

API routes must:

* Validate request input
* Call service layer methods
* Return structured responses

API routes must not:

* Execute subprocess commands
* Access MongoDB directly
* Contain scan orchestration logic
* Wait for Celery task completion

All business logic belongs in the service layer.

---

### 4.2 All Recon Execution Must Use Celery

Tool execution must never run synchronously inside:

* API routes
* Service layer
* Models

Correct pattern:

```python
run_scan.delay(scan_id)
```

The API must return immediately after dispatching the task.

---

### 4.3 Tool Wrapper Contract (Mandatory Format)

Every tool wrapper must return a structured dictionary:

```python
{
    "tool": "tool_name",
    "success": bool,
    "raw_output": str,
    "error": str | None,
    "parsed_data": dict
}
```

Requirements:

* Use subprocess.run()
* Include timeout=300 (default)
* Use capture_output=True
* Catch all exceptions
* Never raise unhandled exceptions
* Always return structured dictionary

Failures must return success=False and include an error message.

---

### 4.4 Scan State Transitions

Valid scan states:

* queued
* running
* completed
* failed

Scan status must never be modified directly:

Incorrect:

```python
scan["status"] = "running"
```

Correct:

```python
scan.set_running()
```

State transition methods must update timestamps and enforce validation.

---

### 4.5 Raw Tool Output Preservation

Before parsing tool results:

1. Store full stdout/stderr in `raw_tool_outputs` collection.
2. Then process and normalize data.
3. Then store structured entities.

Raw outputs must never be discarded.

---

## 5. Database Rules

MongoDB access must occur only through:

```
utils/db.py
```

Copilot must not:

* Create new MongoClient instances in random files
* Duplicate connection logic
* Hardcode collection names in multiple locations

Primary collections:

* scans
* assets
* subdomains
* services
* vulnerabilities
* raw_tool_outputs
* scan_history

Add indexes for frequently queried fields:

* scan_id
* target
* severity
* created_at

---

## 6. Celery Orchestration Pattern

Recon pipeline stages:

1. Subdomain Enumeration
2. DNS Resolution
3. Port Scanning
4. HTTP Probing
5. Technology Detection
6. Vulnerability Scanning
7. Correlation and Risk Scoring

Parallel execution:

* Use celery.group()

Sequential dependencies:

* Use celery.chain()

All task stages must:

* Handle exceptions
* Update scan state appropriately
* Avoid crashing the worker
* Support partial failure handling when appropriate

---

## 7. Risk Correlation and Prioritization

The backend must:

* Associate vulnerabilities with:

  * Service
  * Port
  * IP
  * Domain
* Compute and store risk score
* Store priority level (e.g., High, Medium, Low)

Risk calculation must not be implemented in the frontend.

---

## 8. Frontend Rules (React)

Frontend responsibilities:

* Submit scan requests
* Poll scan status
* Display asset and vulnerability data
* Render attack surface graph
* Support scan comparison view

Frontend must not:

* Execute scanning logic
* Compute severity or risk
* Assume synchronous task completion
* Contain business logic

All data must come from backend APIs.

---

## 9. Configuration Rules

All configuration must be centralized in:

```
config.py
```

Configurable values include:

* MongoDB URI
* Redis URL
* Celery broker URL
* Tool paths
* Default timeouts
* Environment-specific settings

Never hardcode configuration values in tasks, tools, or routes.

---

## 10. Code Generation Guidelines for Copilot

When generating new code:

### New API Endpoint

* Define Pydantic request model
* Add FastAPI route
* Call service method
* Return structured response

### New Tool Wrapper

* Follow wrapper contract exactly
* Include timeout
* Catch all exceptions
* Return structured dict

### New Celery Task

* Accept scan_id
* Update scan state properly
* Store raw output first
* Store normalized entities
* Handle failure safely

---

## 11. Prohibited Patterns

Copilot must avoid generating:

* Blocking calls inside FastAPI routes
* Direct MongoDB queries in API layer
* Missing subprocess timeouts
* Unhandled exceptions in Celery workers
* Direct status modification
* Duplicated database connection logic
* Hardcoded tool paths or credentials

---

## 12. Design Principles

This system is:

* Asynchronous-first
* Service-layer enforced
* Tool-agnostic
* Audit-friendly
* Visualization-driven
* Fault-tolerant

All generated code must maintain:

* Clear separation of concerns
* Safe background execution
* Traceable scan lifecycle
* Consistent data contracts
* Centralized configuration management

---

If needed, this document can be extended with:

* Database schema reference
* API contract specification
* Celery retry and failure policy
* Contribution workflow guidelines
