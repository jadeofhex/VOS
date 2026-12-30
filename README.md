<div align="center">

# 🛡️ VOID OF SOURCE

### Autonomous Source-Code Security Research Platform

[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-177%20passed-brightgreen.svg)]()
[![CVE Knowledge Base](https://img.shields.io/badge/CVE%20KB-454%2C398-orange.svg)]()
[![Exploits](https://img.shields.io/badge/exploits-45%2C869-red.svg)]()
[![License](https://img.shields.io/badge/license-MIT%20%2B%20Attribution-lightgrey.svg)](LICENSE)
[![Repo](https://img.shields.io/badge/repo-jadeofhex%2FVOS-black.svg?logo=github)](https://github.com/jadeofhex/VOS)

**From source to confirmed exploit** — autonomous vulnerability discovery, exploitation, and verification with real execution evidence.

[Workflow](#-workflow) • [Installation](#-installation) • [Usage](#-usage) • [Architecture](#-architecture) • [License](#-license)

<img src="assets/demo-workflow.gif" alt="VOS workflow demo — real command output" width="100%">

<sub>▲ Real terminal output: command discovery → knowledge-base status → live OSV.dev dependency scan → god-mode entry point</sub>

</div>

---

## ✨ Features

**Console-first interface** — bare `vos` opens a Metasploit-style console: `/target` a repo, answer guided intensity (1–3) and yes/no capability prompts, and the engine runs with live phase output. No flag archaeology.

**Autonomous engagement (God Mode)** — one command drives the entire pipeline: recon → static analysis → knowledge-base matching (CVE + local ML + OSV) → LLM exploit reasoning → zero-day synthesis → dynamic confirmation → false-positive adjudication → attack-chain assembly → reporting.

**Real dynamic confirmation** — findings are confirmed by *executing* exploits, not pattern-matching: purpose-built PoC harnesses are compiled against the target's own code and run in a sandbox; verdicts are parsed from machine-readable markers. Every lead leaves through one of three doors — `CONFIRMED`, `DISMISSED`, or `UNTESTED` — and a dismissal still carries its proof.

**Zero-day synthesis** — the LLM exploit reasoner crafts novel exploit variants; working artifacts persist under `reports/poc/<investigation>/zeroday/` with per-variant technique docs, execution records, an index, and a machine-readable bundle.

**Knowledge base + local ML** — 454,398 CVEs, 45,869 exploits, 985 CWEs, 5,894 CVE↔exploit links; instant local type/severity/exploitability classifiers (scikit-learn, CPU-only, no LLM required).

**OSV.dev dependency scanning** — lock-file-aware advisory scans (Cargo.lock, requirements.txt, go.mod, package-lock.json) against crates.io, PyPI, Go, and npm advisories with exact-version matching.

**Hostile-backend dynamic probing** — automatic endpoint-seam discovery in target source, a mock adversarial backend, a payload matrix (terminal-injection, unbounded-body, type-confusion, malformed-binary, extreme numerics), and byte-level classification of how the target handles each attack family.

**Attack-chain assembly** — kill-chain role classification across confirmed findings plus evidence-gap analysis.

**Multi-provider LLM router** — NVIDIA NIM, Groq, OpenRouter, Anthropic, OpenAI, and local Ollama, with automatic fallback.

---

## 🔄 Workflow

```mermaid
flowchart LR
    A[Recon] --> B[Static Analysis]
    B --> C["KB Matching<br/>CVE + ML + OSV"]
    C --> D["Exploit Dev<br/>LLM reasoning"]
    D --> E["Dynamic Confirmation<br/>real execution"]
    E --> F["FP Review<br/>prosecutor / defender debate"]
    F --> G[Attack Chains]
    G --> H[Report]
```

Every phase does real work. The confirmation phase compiles and executes PoC harnesses against the target's own code paths; the FP-review phase re-adjudicates severity with an LLM prosecutor/defender/arbiter debate; dismissed leads keep their disproof as evidence.

---

## 📦 Installation

Verified on Linux with Python 3.10+:

<img src="assets/demo-install.gif" alt="VOS installation demo — real output" width="100%">

<sub>▲ Real output: editable install of `void-of-source` followed by a working `vos` CLI</sub>

```bash
git clone https://github.com/jadeofhex/VOS.git
cd VOS
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

vos version     # sanity check
vos init        # create the database
vos doctor      # system health + configuration
```

Optional developer tooling:

```bash
pip install -e ".[dev]"   # pytest, ruff, mypy, black
```

**LLM providers** — configure keys with `vos models configure` (keys are stored in `~/.vos/.env`, never in the repository). **Knowledge base** — the CVE corpus is a local asset; `vos knowledge train` builds the ML classifiers from it (CPU-only).

---

## 🖥️ Console — the primary interface

Just type `vos`. The Metasploit-style console opens; there are no command lines to memorize:

<img src="assets/demo-console.gif" alt="VOS console demo — real captured session: /target, guided setup, live engagement" width="100%">

<sub>▲ Real captured session: `/target` → guided intensity + capability prompts → live phase output → engagement summary → `/status`</sub>

```text
vos > /target /path/to/repo        # or: /target https://github.com/org/repo
      Scan intensity?  [1] Quick  [2] Standard  [3] Deep   → 2
      Docker sandbox? [y/N]  ·  Zero-day synthesis? [Y/n]  ·  Web research? [y/N]
      Start engagement now? [Y/n] → y

      ▶ recon running...   ✓ recon completed (3.2s)
      ▶ static_analysis running...   ▶ kb_matching ...   ▶ exploit_dev ...

      Engagement Complete — 7 static findings, 3 confirmed, 4 zero-day files

vos > /findings 1                  # payload, evidence, PoC artifact paths
vos > /research log4j rce          # autonomous internet PoC hunt
vos > /exit
```

The leading `/` is optional. `/help` lists everything; `/status` shows phase
timings and LLM token savings from the response cache.

---

## ⌨️ Non-interactive commands

Every console capability is also a scriptable CLI command:

| Command | What it does |
|---|---|
| `vos god <target> --name <n> --scan standard` | Full autonomous engagement, end to end |
| `vos god <target> --no-docker` | Same engagement without container targets |
| `vos analyze <repo>` | Static security analysis of a repository |
| `vos probe <repo> -c "<cmd>" -m terminal_injection` | Hostile-backend dynamic probe (repeatable `-c`/`-m`) |
| `vos knowledge status` | Knowledge-base + trained-model status |
| `vos knowledge osv <path>` | OSV.dev advisory scan of dependency lock files |
| `vos knowledge train` | Train the local ML classifiers |
| `vos knowledge classify "<text>"` | Instant ML classification (no LLM) |
| `vos knowledge search "<query>"` | CVE + exploit knowledge-base search |
| `vos models list` / `configure` / `test` | LLM provider management and connectivity tests |
| `vos` (no args) / `vos console` | Metasploit-style interactive console (primary interface) |
| `vos doctor` | System health and configuration check |
| `vos leads` / `findings` / `agents` | Engagement data management |

Every command accepts `--help`. Engagements write full reports (Markdown + JSON) under `reports/`.

---

## 🏗️ Architecture

```
vos/
├── cli/           Typer CLI + interactive console
├── agents/        specialist agents — analysis, confirmation loop, zero-day
│                  crafting, swarming, attack chains, hostile probing,
│                  runtime & integrated testing
├── orchestrator/  phase-graph engine + live orchestrator
├── knowledge/     CVE database, ML trainer/scorer, dependency matcher,
│                  OSV scanner, chaining
├── llm/           multi-provider router with fallback
└── god_mode.py    end-to-end engagement engine
```

**177 tests** across the unit suites: detection upgrades, OSV scanner, hostile probe, confirmation agent, zero-day artifacts, and more.

---

## 📄 License

**MIT License with Attribution Requirement** — Copyright (c) 2026 **Ameed Bin Waheed**.

Key terms: attribution must accompany all copies and derivatives; **no use by any AI agent or autonomous system**; and any repost, mirror, or recreation — in whole or substantial part — must prominently credit the author. Note: the attribution and AI-agent clauses make this a non-OSI-compatible MIT derivative. Full text: [LICENSE](LICENSE).

---

## 👤 Author

**Ameed Bin Waheed** — [github.com/jadeofhex](https://github.com/jadeofhex)