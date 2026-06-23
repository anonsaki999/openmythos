# OpenMythos

*> AI-Powered Red Team Arsenal - LLM-driven cybersecurity toolkit with 74+ tools

```text
   ____                   __  ___      __  __
  / __ \____  ___  ____  /  |/  /_  __/ /_/ /_  ____  _____
 / / / / __ \/ _ \/ __ \/ /|_/ / / / / __/ __ \/ __ \/ ___/
/ /_/ / /_/ /  __/ / / / /  / / /_/ / /_/ / / / /_/ (__  )
\____/ .___/\___/_/ /_/_/  /_/\__, /\__/_/ /_/\____/____/
    /_/                       /____/
```

## Features

- **74+ Security Tools** across 8 attack categories (recon, web, exploit, password, network, post-exploit, osint, code audit)
- **Smart Tool Routing** - LLM first classifies your goal, then loads only the relevant tool set
- **Infinite Agentic Loop** - never stops until the goal is achieved; auto-installs missing tools
- **Mode 1: Chat** - describe your objective in natural language; CVE search, goal generation, then autonomous attack
- **Mode 2: TUI** - classic Textual-based interactive menu with structured pentest workflows
- **Code Audit** - full LLM analysis of any folder or GitHub repo (auto-clone)
- **Custom LLM** - bring your own endpoint, model, and API key (OpenAI, Ollama, vLLM, etc.)

## Installation

```bash
git clone https://github.com/your-account/openmythos
cd openmythos
pip install -e .
```

## Quick Start

```bash
# Interactive mode selector
openmythos

# Chat mode (natural language)
openmythos chat

# Classic TUI menu
openmythos tui

# List all tools
openmythos tools

# Configure LLM endpoint
openmythos config --set llm.base_url https://api.openai.com/v1
openmythos config --set llm.model gpt-4o
openmythos config --set llm.api_key sk-...
```

## Environment Variables

```bash
export OPENMYTHOS_API_KEY=sk-...
export OPENMYTHOS_BASE_URL=https://api.openai.com/v1
export OPENMYTHOS_MODEL=gpt-4o
```

### Upgrading from Socrates-Kit

OpenMythos still reads the legacy `SOCRATES_*` environment variables when the
new `OPENMYTHOS_*` names are not set. Existing config, RAG, knowledge-graph, and
session data under `~/.socrates-kit` are discovered automatically; new data is
written under `~/.openmythos`.

## Tool Categories

| Category | Tools | Description |
|----------|-------|-------------|
| **recon** | 15 | nmap, masscan, subfinder, amass, httpx, shodan, ... |
| **web** | 15 | nuclei, sqlmap, gobuster, ffuf, dalfox, nikto, ... |
| **exploit** | 10 | metasploit, searchsploit, evil-winrm, crackmapexec, ... |
| **password** | 8 | hydra, hashcat, john, medusa, crunch, cewl, ... |
| **network** | 8 | tshark, responder, bettercap, mitm6, socat, ... |
| **post_exploit** | 6 | bloodhound, empire, ligolo-ng, chisel, pwncat, ... |
| **osint** | 5 | sherlock, holehe, maigret, phoneinfoga, ... |
| **code_audit** | 7 | semgrep, bandit, trufflehog, gitleaks, grype, ... |

## LLM Compatibility

Any OpenAI-compatible API:

- OpenAI (GPT-4o, GPT-4 Turbo)
- Anthropic Claude (via compatible proxy)
- Ollama (local models)
- vLLM, LM Studio, Together, Groq, etc.

## Legal Disclaimer

This tool is intended for **authorized security testing only**. Only use against systems you own or have explicit written permission to test. The authors are not responsible for any misuse or damage.

## Output

All sessions are saved to `~/.openmythos/output/session-<timestamp>.json` with full tool output, findings, and the final attack report.
