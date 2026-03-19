# MoveSec — AI Security Auditor for Move

> **Free & open source.** Bring your own [Anthropic API key](https://console.anthropic.com/) — no subscription required.

A VS Code extension that performs deep security audits on **Sui Move** and
**Aptos/Libra Move** smart contracts using Claude AI. Combines offline static analysis,
6 specialist skill modules, LSP diagnostic integration, expression-level math/logic
analysis, and official documentation context — all fed into Claude for a structured
vulnerability report.

---

## Features

| Feature | Description |
|---------|-------------|
| **AI Deep Audit** | Claude audits your contract line-by-line with severity, CWE IDs, code snippets, and fixes |
| **Math & Logic Analyzer** | 12 offline checks: overflow, precision loss, AMM invariants, fee ordering, rounding |
| **Static Analysis** | 50+ offline regex rules (SUI-001–012, LIBRA-001–009, CMN-001–004, MATH-001–008) |
| **6 Specialist Skills** | Flash loans, access control, token economics, upgrade safety, DeFi patterns, arithmetic |
| **LSP Integration** | Reads `move-analyzer` diagnostics — Claude fixes compiler errors too |
| **Official Docs** | 17 Sui + Aptos documentation entries injected as context during analysis |
| **Skills Manager UI** | Toggle skills on/off, add custom audit rules with your own prompts |
| **HTML + Markdown Reports** | Professional audit reports with severity badges and doc links |
| **Inline Diagnostics** | Red/yellow squiggles placed directly at vulnerable lines |
| **Auto-Analyze on Save** | Optional background scanning |

---

## Requirements

- **VS Code** ≥ 1.85
- **Python** ≥ 3.9
- An **Anthropic API key** — [get one here](https://console.anthropic.com/)

---

## Quick Start

### 1 — Install the extension

**From Marketplace:** Search `MoveSec` in the Extensions panel.

**From source:**
```bash
git clone https://github.com/movesec/movesec-vscode
cd movesec-vscode
npm install && npm run compile
code .   # then press F5
```

**From .vsix:**
```bash
code --install-extension movesec-1.0.0.vsix
```

### 2 — Set your API key

`Ctrl+Shift+P` → **MoveSec: Set Claude API Key**

Your key is stored in VS Code's encrypted secret storage — never written to disk.

### 3 — Install Python dependencies

`Ctrl+Shift+P` → **MoveSec: Install Python Dependencies**

Or manually:
```bash
cd python && pip install -r requirements.txt
```

### 4 — Analyze a contract

Open any `.move` file → `Ctrl+Shift+P` → **MoveSec: Analyze Current File**

---

## Commands

| Command | Description |
|---------|-------------|
| `MoveSec: Analyze Current File` | Deep audit of the open .move file |
| `MoveSec: Analyze Entire Workspace` | Audit all .move files in the workspace |
| `MoveSec: Generate Security Report` | Export last results as HTML + Markdown |
| `MoveSec: Set Claude API Key` | Store your Anthropic key securely |
| `MoveSec: Manage Skills` | Toggle skills, add custom audit rules |
| `MoveSec: Start Analysis Server` | Manually start the background Python server |
| `MoveSec: Stop Analysis Server` | Stop the background server |
| `MoveSec: Install Python Dependencies` | Install Python packages |

---

## Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `movesec.claudeModel` | `claude-opus-4-5` | Claude model (Opus = best, Haiku = fastest/cheapest) |
| `movesec.language` | `auto` | `auto`, `sui_move`, or `libra_move` |
| `movesec.serverPort` | `7890` | Local analysis server port |
| `movesec.autoAnalyze` | `false` | Auto-scan on file save |
| `movesec.pythonPath` | `python3` | Python interpreter path |

---

## Skills System

MoveSec ships with **6 built-in skills** that fire automatically when relevant code patterns are detected:

| Skill | Triggers on | What it checks |
|---|---|---|
| `flash_loan` | `flash_loan`, `borrow`, `pool` | Loan repayment, price manipulation, MEV |
| `access_control` | `admin`, `cap`, `signer`, `owner` | Capability checks, unprotected entry fns |
| `token_economics` | `mint`, `burn`, `supply`, `treasury` | Supply controls, infinite mint, economics |
| `upgrade_safety` | `upgrade`, `migrate`, `init` | Upgrade guards, storage compatibility |
| `defi_patterns` | `swap`, `liquidity`, `amm`, `oracle` | DeFi-specific vulnerability patterns |
| `logic_math` | `balance`, `amount`, `fee`, `rate` | Overflow, precision loss, invariants |

### Adding custom skills

`Ctrl+Shift+P` → **MoveSec: Manage Skills** → **Add Custom Skill**

Provide a name, description, trigger keywords, and a Claude prompt. Custom skills are stored in `~/.movesec/skills_config.json`.

---

## Architecture

```
VS Code Extension (TypeScript)
    │
    ├── reads move-analyzer LSP diagnostics
    └── python/server.py  (127.0.0.1:7890)
            │
            ├── math_analyzer.py     ← 12 expression-level arithmetic checks
            ├── move_security.py     ← 50+ regex static rules
            ├── skills/              ← 6 specialist audit modules
            ├── sui_docs.py          ← 17 official doc entries (context injection)
            ├── claude_client.py     ← Anthropic API
            ├── analyzer.py          ← orchestration
            └── report_generator.py  ← HTML + Markdown output
```

The server binds **only to 127.0.0.1** — never reachable from the network.

---

## Contributing

PRs welcome!

```bash
git clone https://github.com/movesec/movesec-vscode
cd movesec-vscode
npm install
# Run Python tests
cd python && python3 test_math.py && python3 test_skills.py && python3 test_report.py
```

Good first contributions:
- Add static rules to `python/move_security.py`
- Add a new skill by copying `python/skills/defi_patterns.py`
- Expand doc entries in `python/sui_docs.py`
- Improve math heuristics in `python/math_analyzer.py`

---

## Privacy & Security

- API key stored in VS Code encrypted secret storage, passed to the Python process as an env variable — never written to disk or logged
- Flask server accepts connections from `127.0.0.1` only
- Source code is sent to Anthropic's API over HTTPS — see [Anthropic's privacy policy](https://www.anthropic.com/privacy)

---

## License

MIT — see [LICENSE](LICENSE)


---

## Features

| Feature | Description |
|---------|-------------|
| **AI Deep Audit** | Sends Move source to Claude for semantic vulnerability analysis |
| **Static Analysis** | Fast offline regex scan for 20+ known Move anti-patterns |
| **Inline Diagnostics** | Red / yellow squiggles placed directly at vulnerable lines |
| **Security Reports** | Generate self-contained HTML or Markdown audit reports |
| **Workspace Scan** | Audit all `.move` files in a project in one command |
| **Auto-Detect Dialect** | Automatically recognises Sui vs Aptos / Libra Move patterns |
| **Secure Key Storage** | API key stored in VS Code secret storage (OS keychain) |

---

## Requirements

- **VS Code** ≥ 1.85
- **Node.js** ≥ 18 (for building the extension)
- **Python** ≥ 3.10
- An **Anthropic API key** — get one at <https://console.anthropic.com>

---

## Quick Start

### 1 — Install Python dependencies

```bash
cd /path/to/MoveSec
pip3 install -r python/requirements.txt
```

Or use the command palette:
> **MoveSec: Install Python Dependencies**

### 2 — Build the TypeScript extension

```bash
npm install
npm run compile
```

### 3 — Open in VS Code

```bash
code /path/to/MoveSec
```

Press **F5** to launch the Extension Development Host.

### 4 — Set your Claude API key

Open the Command Palette (`Ctrl+Shift+P`) and run:
> **MoveSec: Set Claude API Key**

Enter your `sk-ant-…` key. It is stored securely via VS Code's secret storage and
is **never written to disk** or logged.

### 5 — Analyze a file

Open any `.move` file and either:
- Press `Ctrl+Shift+P` → **MoveSec: Analyze Current File**
- Right-click in the editor → **MoveSec: Analyze Current File**
- Click the shield icon in the editor toolbar

---

## Commands

| Command | Description |
|---------|-------------|
| `MoveSec: Analyze Current File` | Audit the active `.move` file |
| `MoveSec: Analyze Entire Workspace` | Audit all `.move` files in the workspace |
| `MoveSec: Generate Security Report` | Open the last analysis as an HTML report |
| `MoveSec: Set Claude API Key` | Store your Anthropic API key securely |
| `MoveSec: Install Python Dependencies` | Run `pip install -r requirements.txt` |
| `MoveSec: Start Analysis Server` | Start the Python backend server |
| `MoveSec: Stop Analysis Server` | Stop the Python backend server |

---

## Configuration

Open **Settings** (`Ctrl+,`) and search for `movesec`.

| Setting | Default | Description |
|---------|---------|-------------|
| `movesec.claudeModel` | `claude-opus-4-5` | Claude model to use |
| `movesec.language` | `auto` | Move dialect (`auto`, `sui_move`, `libra_move`) |
| `movesec.serverPort` | `7890` | Local server port |
| `movesec.autoAnalyze` | `false` | Analyze on every save |
| `movesec.pythonPath` | `python3` | Path to Python interpreter |

---

## Architecture

```
VS Code Extension (TypeScript)
    │  Commands, diagnostics, webview panels
    │  Spawns Python server, communicates over localhost HTTP
    ▼
Python Flask Server  (python/server.py)  — port 7890
    │
    ├─► Static Analyzer  (python/move_security.py)
    │       Regex pattern matching for 20+ Move anti-patterns
    │       Runs instantly, no API cost
    │
    ├─► Claude AI Client  (python/claude_client.py)
    │       Sends code + static hints to Anthropic API
    │       Returns structured JSON vulnerability list
    │
    └─► Report Generator  (python/report_generator.py)
            Produces self-contained HTML & Markdown reports
```

The backend server binds **only to 127.0.0.1** and is never reachable from
the network. The API key is injected as an environment variable (not a CLI arg)
to prevent exposure via process listing.

---

## Vulnerability Classes Detected

### Sui Move
- Object ownership & capability violations
- Unprotected `public entry fun` functions  
- Integer overflow / underflow in coin arithmetic
- `transfer::share_object` / `freeze_object` misuse
- Missing `TxContext` in entry functions
- Resource / coin leakage
- Flash-loan vector identification
- Unbounded loops (gas DoS)
- Missing event emission on state changes

### Libra / Aptos Move
- Missing signer address validation
- `borrow_global` without `exists<T>()` guard
- Resource storage leaks (`move_to` without cleanup path)
- Timestamp dependency in security logic
- Public capability getter functions
- Unbounded `Table` / `vector` growth
- Missing abort code constants

---

## Security Notes

- The API key is stored in VS Code's encrypted secret storage and passed to the
  Python process as an environment variable — it is never written to disk or
  printed in logs.
- The Flask analysis server accepts connections from `127.0.0.1` only.
- Source code sent to Claude is transmitted over HTTPS to Anthropic's API.
  Review Anthropic's [data usage policy](https://www.anthropic.com/legal/privacy)
  before auditing confidential contracts.

---

## License

MIT
