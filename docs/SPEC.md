# VOS Lead Validation & Exploitation Testing Engine

## Overview

VOS (Void Of Source) is a CLI-first autonomous source-code security research platform. This document specifies Phase 2: the validation engine that takes suspicious security leads, generates tests, executes controlled experiments, and determines whether leads are confirmed vulnerabilities.

## Core Concepts

### Lead vs Finding

**Lead**: A suspicious code pattern, behavior, or potential vulnerability that requires investigation. Leads are hypotheses that may or may not become actual vulnerabilities.

**Finding**: A validated, confirmed vulnerability with evidence and reproduction steps. Findings are the end result of successful lead validation.

### Lead State Machine

```
DISCOVERED → INVESTIGATING → CONFIRMED
                           → REJECTED
                           → INCONCLUSIVE
                           → NEEDS_REVIEW
```

**States:**
- `DISCOVERED`: Initial detection, not yet investigated
- `INVESTIGATING`: Active validation pipeline running
- `CONFIRMED`: Validated as a real vulnerability (promoted to Finding)
- `REJECTED`: Determined to be false positive or not exploitable
- `INCONCLUSIVE`: Insufficient evidence to determine
- `NEEDS_REVIEW`: Requires human review or additional context

## Validation Pipeline (14 Steps)

1. **Context Retrieval**: Gather source code, dependencies, configuration
2. **Pattern Analysis**: Understand the suspicious code pattern
3. **Vulnerability Classification**: Map to CWE/CVE if applicable
4. **Test Strategy Generation**: Design validation approach
5. **Test Case Generation**: Create specific test cases
6. **Environment Setup**: Prepare isolated execution environment
7. **Pre-condition Validation**: Verify test prerequisites
8. **Test Execution**: Run controlled experiments
9. **Evidence Collection**: Capture outputs, side effects, state changes
10. **Result Analysis**: Determine if vulnerability is confirmed
11. **Confidence Scoring**: Assess validation confidence level
12. **Finding Promotion**: Convert confirmed leads to findings
13. **Evidence Preservation**: Store all artifacts securely
14. **State Persistence**: Update lead status and metadata

## Architecture

### Modules

- **lead**: Lead entity, state management, transitions
- **finding**: Finding entity, promotion logic
- **pipeline**: 14-step validation orchestration
- **testgen**: Test case generation from source analysis
- **executor**: Controlled execution in safe environments
- **evidence**: Evidence collection and preservation
- **storage**: PostgreSQL persistence layer
- **cli**: Command-line interface

### Data Flow

```
Source Code → Lead Detection → Lead Creation
                                    ↓
                            Validation Pipeline
                                    ↓
                    ┌───────────────┼───────────────┐
                    ↓               ↓               ↓
                CONFIRMED      REJECTED      INCONCLUSIVE
                    ↓               ↓               ↓
                Finding         (logged)      (logged)
```

## Database Schema

### leads table
- id (BIGSERIAL PRIMARY KEY)
- source_type (TEXT) - 'static_analysis', 'dynamic_analysis', 'manual', 'ai_detection'
- source_location (TEXT) - file:line or URL
- pattern_type (TEXT) - vulnerability class/pattern
- confidence (REAL) - initial detection confidence 0-1
- state (TEXT) - current state in state machine
- metadata (JSONB) - additional context
- created_at, updated_at (TIMESTAMPTZ)

### findings table
- id (BIGSERIAL PRIMARY KEY)
- lead_id (BIGINT REFERENCES leads(id))
- cwe_id (TEXT) - CWE identifier
- severity (TEXT) - critical/high/medium/low
- title (TEXT)
- description (TEXT)
- evidence (JSONB) - validation evidence
- reproduction_steps (TEXT[])
- status (TEXT) - 'confirmed', 'false_positive', 'needs_review'
- created_at, updated_at (TIMESTAMPTZ)

### validation_runs table
- id (BIGSERIAL PRIMARY KEY)
- lead_id (BIGINT REFERENCES leads(id))
- pipeline_step (INTEGER) - current step (1-14)
- status (TEXT) - 'running', 'completed', 'failed'
- started_at, completed_at (TIMESTAMPTZ)
- error (TEXT) - if failed

### evidence table
- id (BIGSERIAL PRIMARY KEY)
- lead_id (BIGINT REFERENCES leads(id))
- type (TEXT) - 'output', 'screenshot', 'network', 'file_change'
- content (JSONB) - evidence data
- timestamp (TIMESTAMPTZ)

## CLI Commands

```bash
# Lead management
vos lead list                    # List all leads
vos lead show <id>              # Show lead details
vos lead create <source>        # Create lead from source

# Validation
vos validate <lead-id>          # Run validation pipeline
vos validate --batch <file>     # Batch validate leads

# Findings
vos finding list                # List confirmed findings
vos finding show <id>           # Show finding details
vos finding export <id>         # Export finding report

# Reports
vos report summary              # Summary of leads/findings
vos report stats                # Statistics
```

## Safety & Isolation

- All test execution in isolated environments (containers/sandboxes)
- No direct access to production systems
- Resource limits (CPU, memory, network)
- Timeout enforcement
- Audit logging of all actions

## Integration Points

- **CLI**: Primary interface for operators
- **Orchestrator**: Manages concurrent validations
- **Storage**: PostgreSQL for persistence
- **Evidence Store**: File system or object storage for artifacts

## Non-Goals (Phase 2)

- Automated exploitation (beyond reproduction)
- Web UI (CLI only)
- Real-time monitoring
- Distributed execution (single-node first)