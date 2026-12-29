<div align="center">

# 🛡️ VOS - Void of Source

**Advanced AI-Powered Security Testing & Vulnerability Analysis Platform**

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-42%20passed-brightgreen.svg)]()
[![CVEs](https://img.shields.io/badge/CVEs-454K+-orange.svg)]()
[![Exploits](https://img.shields.io/badge/exploits-45K+-red.svg)]()
[![License](https://img.shields.io/badge/license-Proprietary-lightgrey.svg)]()

*Automated vulnerability discovery, exploitation, and security testing — from source to confirmed exploit*

[Features](#-features) • [Quick Start](#-quick-start) • [Architecture](#-architecture) • [Knowledge Base](#-knowledge-base) • [Examples](#-examples)

</div>

---

## ✨ Features

### 🤖 Intelligent Agents
- **Runtime Testing Agent** - Automated vulnerability discovery and exploitation against live applications
- **Exploit Crafting Agent** - AI-powered exploit development and attack chain planning
- **Research Agent** - Security research and hypothesis generation
- **Validation Agent** - Vulnerability verification and impact assessment

### 📚 Massive Knowledge Base
- **454,398 CVEs** - Complete CVE database (1999-2027)
- **985 CWEs** - Comprehensive weakness classifications
- **45,869 Exploits** - Exploit-DB integration with CVE mapping
- **Real-time Updates** - Automated knowledge base builder

### 🔧 Multi-Protocol Testing
- **HTTP/HTTPS** - REST API, GraphQL, web applications
- **CLI** - Command-line interface testing
- **gRPC** - gRPC service testing
- **WebSocket** - Real-time communication testing
- **Database** - SQL injection and database security testing

### 🎯 Advanced Capabilities
- **Attack Chain Planning** - Multi-step vulnerability chaining
- **Vulnerability Crafting** - Discover new vulnerability patterns
- **Live Orchestration** - Real-time agent coordination with Rich UI
- **Docker Isolation** - Sandboxed security testing
- **LLM Integration** - Multi-provider support (OpenRouter, Anthropic, OpenAI, NVIDIA, Groq)

---

## 🚀 Quick Start

### Installation

```bash
# Clone the repository
git clone https://github.com/jadeofhex/VOS.git
cd VOS

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -e .
```

### Configuration

```bash
# Copy environment template
cp .env.example .env

# Edit with your API keys
nano .env
```

**Required Configuration:**
```bash
# LLM Provider (choose one)
OPENROUTER_API_KEY=your_key_here
# or
ANTHROPIC_API_KEY=your_key_here
# or
OPENAI_API_KEY=your_key_here

# Database (default: SQLite)
VOS_DATABASE_URL=sqlite:///~/.vos/vos.db
```

### Build Knowledge Base (Optional)

```bash
# Download sources (6GB, ~10 minutes)
python3 vos/knowledge/vulnerability_kb_builder.py

# Build takes ~15 minutes, creates 964MB database
# Includes: 454K CVEs, 985 CWEs, 45K exploits
```

### Run Tests

```bash
# Run all tests
pytest tests/

# Expected output: 42 passed
```

---

## 🏗️ Architecture

```
VOS/
├── vos/
│   ├── agents/           # Specialized security agents
│   │   ├── runtime_tester.py      # Runtime testing agent
│   │   ├── exploit_crafter.py     # Exploit development
│   │   ├── specialized.py         # Research, validation, etc.
│   │   └── live_orchestrator.py   # Real-time coordination
│   ├── knowledge/        # Vulnerability knowledge base
│   │   ├── vulnerabilities.py     # 48 curated vulnerability types
│   │   ├── chaining.py            # Attack chain definitions
│   │   ├── manager.py             # Knowledge manager API
│   │   └── vulnerability_kb_builder.py  # KB builder
│   ├── orchestrator/     # Swarm orchestration
│   ├── llm/             # Multi-provider LLM integration
│   ├── tools/           # Security testing tools
│   └── cli/             # Command-line interface
├── tests/               # Comprehensive test suite
├── docs/               # Documentation
└── knowledge_base/     # Generated knowledge base (gitignored)
```

---

## 📊 Knowledge Base

### Statistics

| Metric | Count |
|--------|-------|
| **CVEs** | 454,398 |
| **CWEs** | 985 |
| **Exploits** | 45,869 |
| **CVE-Exploit Mappings** | 5,894 |
| **Database Size** | 964MB |

### Severity Distribution

```
CRITICAL:  14,319  (3.2%)
HIGH:      70,284  (15.5%)
MEDIUM:    79,736  (17.5%)
LOW:        9,728  (2.1%)
UNKNOWN:  280,331  (61.7%)
```

### Top CWE Categories

1. **CWE-79** - Cross-site Scripting (29,626 CVEs)
2. **CWE-89** - SQL Injection (12,092 CVEs)
3. **CWE-862** - Missing Authorization (11,137 CVEs)
4. **CWE-22** - Path Traversal (6,369 CVEs)
5. **CWE-352** - CSRF (5,829 CVEs)

### Exploit Platforms

- **PHP**: 22,470 exploits
- **Windows**: 9,703 exploits
- **Multiple**: 3,066 exploits
- **Linux**: 2,893 exploits
- **Hardware**: 1,649 exploits

---

## 💡 Examples

### Runtime Testing Agent

```python
from vos.agents.runtime_tester import RuntimeTestingAgent
from vos.agents.base import AgentContext, AgentType

# Create agent
context = AgentContext(
    investigation_id="inv-001",
    task_id="task-001",
    repository_path="/path/to/target"
)

agent = RuntimeTestingAgent(
    agent_id="agent-001",
    objective="Test web application for vulnerabilities",
    context=context
)

# Run agent
result = await agent.run()
print(f"Found {len(result.output.get('confirmed_vulnerabilities', []))} vulnerabilities")
```

### Vulnerability Knowledge Base

```python
from vos.knowledge import VulnerabilityKnowledgeManager

# Initialize manager
kb = VulnerabilityKnowledgeManager()

# Search vulnerabilities
results = kb.search_vulnerabilities("SQL injection")
for vuln in results:
    print(f"{vuln.name}: {vuln.severity}")

# Get exploit strategies
strategies = kb.get_exploit_strategies("sql_injection")
for strategy in strategies:
    print(f"{strategy['name']}: {strategy['description']}")

# Suggest attack chains
chains = kb.suggest_attack_chains(["command_injection", "file_read"])
for chain in chains:
    print(f"Chain: {chain.name}")
```

### Exploit Crafting

```python
from vos.agents.exploit_crafter import ExploitCrafterAgent

agent = ExploitCrafterAgent(
    agent_id="crafter-001",
    objective="Develop exploit for SQL injection",
    context=context
)

# Analyze code for vulnerabilities
findings = await agent.analyze_for_vulnerabilities(source_code)

# Develop exploit
exploit = await agent.develop_exploit("sql_injection", source_context)

# Plan attack chain
chain = await agent.plan_attack_chain(["sqli", "file_read", "rce"])
```

---

## 🔒 Security

### Best Practices

- ✅ All secrets stored in environment variables
- ✅ No hardcoded API keys or credentials
- ✅ Docker isolation for sandboxed testing
- ✅ Rate limiting and resource constraints
- ✅ Comprehensive audit logging

### Configuration

```bash
# .env file (gitignored)
OPENROUTER_API_KEY=sk-or-v1-xxxxx
VOS_DATABASE_URL=sqlite:///~/.vos/vos.db
VOS_ALLOW_EXTERNAL_CALLBACKS=false
VOS_SANDBOX_MODE=true
```

---

## 🧪 Testing

```bash
# Run all tests
pytest tests/

# Run with coverage
pytest tests/ --cov=vos --cov-report=html

# Run specific test file
pytest tests/unit/test_runtime_tester.py -v

# Expected: 42 tests passed
```

---

## 📖 Documentation

- [Architecture Guide](docs/ARCHITECTURE.md)
- [Agent Development](docs/AGENTS.md)
- [Knowledge Base API](docs/KNOWLEDGE_BASE.md)
- [Deployment Guide](docs/DEPLOYMENT.md)

---

## 🤝 Contributing

This is a proprietary internal tool. For questions or issues, contact the development team.

---

## 📄 License

Proprietary - Internal Use Only

---

## 🙏 Acknowledgments

- [CVE Project](https://cve.mitre.org/) - Common Vulnerabilities and Exposures
- [MITRE CWE](https://cwe.mitre.org/) - Common Weakness Enumeration
- [Exploit-DB](https://www.exploit-db.com/) - Exploit Database
- [OWASP](https://owasp.org/) - Open Web Application Security Project

---

<div align="center">

**Built with ❤️ for security researchers**

[Report Bug](https://github.com/jadeofhex/VOS/issues) • [Request Feature](https://github.com/jadeofhex/VOS/issues)

</div>
