# agentsh + Tensorlake

Runtime security governance for AI agents using [agentsh](https://github.com/canyonroad/agentsh) v0.19.0 with [Tensorlake](https://www.tensorlake.ai/) Firecracker microVM sandboxes.

## Why agentsh + Tensorlake?

**Tensorlake provides isolation. agentsh provides governance.**

Tensorlake sandboxes give AI agents an isolated Firecracker microVM. But isolation alone doesn't prevent an agent from:

- **Exfiltrating data** to unauthorized endpoints
- **Accessing cloud metadata** (AWS/GCP/Azure credentials at 169.254.169.254)
- **Leaking secrets** in outputs (API keys, tokens, PII)
- **Running dangerous commands** (sudo, ssh, kill, nc)
- **Reaching internal networks** (10.x, 172.16.x, 192.168.x)
- **Deleting workspace files** permanently

agentsh adds the governance layer that controls what agents can do inside the sandbox, providing defense-in-depth:

```
+---------------------------------------------------------+
|  Tensorlake Firecracker microVM (Isolation)             |
|  +---------------------------------------------------+  |
|  |  agentsh (Governance)                             |  |
|  |  +---------------------------------------------+  |  |
|  |  |  AI Agent                                   |  |  |
|  |  |  - Commands are policy-checked              |  |  |
|  |  |  - Network requests are filtered            |  |  |
|  |  |  - File I/O is intercepted (FUSE)           |  |  |
|  |  |  - Secrets are redacted from output         |  |  |
|  |  |  - All actions are audited                  |  |  |
|  |  +---------------------------------------------+  |  |
|  +---------------------------------------------------+  |
+---------------------------------------------------------+
```

## What agentsh Adds

| Tensorlake Provides | agentsh Adds |
|---------------------|--------------|
| Firecracker microVM isolation | Command blocking (shell shim + seccomp) |
| Sub-second cold-start | File I/O policy (FUSE + Landlock) |
| Snapshot, clone, resume | Domain allowlist/blocklist |
| Per-call resource sizing | Cloud metadata blocking |
| | Kernel-level network interception (ptrace) |
| | Environment variable filtering |
| | Secret detection and redaction (DLP) |
| | Bash builtin interception (BASH_ENV) |
| | Soft-delete file quarantine |
| | LLM request auditing |
| | Complete audit logging |

## Quick Start

### Prerequisites

- Git (the Quick Start uses `git clone`)
- Python 3.11+
- A Tensorlake account ([cloud.tensorlake.ai](https://cloud.tensorlake.ai))
- `TENSORLAKE_API_KEY` set in the environment
- (Optional) `ANTHROPIC_API_KEY` for `demo_agent.py`

### Build and run

```bash
git clone https://github.com/canyonroad/agentsh-tensorlake
cd agentsh-tensorlake
python -m venv .venv && .venv/bin/pip install -e .

# One-time: register the custom image
.venv/bin/python build_image.py

# Run the security test grid (52 tests across 7 categories)
.venv/bin/python example.py

# Demo: snapshot/restore preserves policy
.venv/bin/python demo_snapshot.py

# Demo: Anthropic Claude agent loop with tool-use through agentsh
.venv/bin/python demo_agent.py
```

## How It Works

agentsh replaces `/bin/bash` with a [shell shim](https://www.agentsh.org/docs/#shell-shim) that routes every command through the policy engine:

```
sandbox.run: /bin/bash -c "sudo whoami"
                |
                v
       +-------------------+
       |  Shell Shim       |  /bin/bash -> agentsh-shell-shim
       |  (intercepts)     |
       +--------+----------+
                |
                v
       +-------------------+
       |  agentsh server   |  Policy evaluation + FUSE
       |  (auto-started)   |  file interception
       +--------+----------+
                |
         +------+------+
         v             v
    +---------+   +---------+
    |  ALLOW  |   |  BLOCK  |
    |  exit:0 |   |  exit:126|
    +---------+   +---------+
```

`AGENTSH_SHIM_FORCE=1` ensures the shim activates even when Tensorlake's exec API may not allocate a TTY.

## Configuration

Security policy is split across two files:

- **`config.yaml`** — Server runtime: FUSE, seccomp, Landlock, ptrace, DLP patterns, LLM proxy, env_inject (BASH_ENV)
- **`default.yaml`** — Allow/deny rules: command rules, network rules, file rules, environment policy

See the [agentsh documentation](https://www.agentsh.org/docs/) for the full policy reference.

## Project Structure

```
agentsh-tensorlake/
├── README.md
├── LICENSE
├── pyproject.toml
├── build_image.py        # Python Image() builder; registers agentsh-sandbox-v0_19_0
├── config.yaml           # agentsh server runtime config
├── default.yaml          # agentsh policy rules
├── example.py            # 52 security tests + capability discovery
├── demo_snapshot.py      # snapshot/restore preserves policy
├── demo_agent.py         # Anthropic agent loop with run_shell tool
└── DETECT.md             # Verbatim agentsh detect output (created by user, see below)
```

## Testing

`example.py` opens with a `CAPABILITY DISCOVERY (agentsh detect)` section, then runs 52 security tests across 8 sections:

- **Diagnostics** — FUSE mount, BASH_ENV, builtin disabling, security mode
- **Allowed operations** — whoami, id, pwd, ls, version, env vars
- **Blocked commands** — sudo, su, kill -9 1
- **File access blocking** — write to /etc, /usr/bin, /var; read /etc/shadow; symlink escape
- **Network blocking** — evil.com blocked, allowed domains reachable
- **Multi-context blocking** — env/xargs/find -exec/Python subprocess sudo
- **FUSE protection** — cp/touch/dd/tee/mkdir to protected paths
- **Soft delete** — rm quarantines, agentsh trash list/restore round-trip

```bash
.venv/bin/python example.py
```

## Protection Score

> **TBD — fill from your own `agentsh detect` capture.**
>
> The Protection Score table below has placeholder values. To fill it:
>
> 1. Run `.venv/bin/python example.py` against your Tensorlake account. The first section is `CAPABILITY DISCOVERY (agentsh detect)` — copy the output verbatim into a new file `DETECT.md` at the repo root.
> 2. For each backend agentsh reports as `available` / `unavailable`, fill the corresponding row of the table below with the score and a one-line description.
> 3. If the total is < 100, add a "For Tensorlake Engineers" subsection listing the missing backends and what runtime change would close them (mirror the structure of the daytona-test reference repo).
> 4. If the total is 100, replace this paragraph and the TBD note with: "Result: complete enforcement. Tensorlake's Firecracker microVM exposes every backend agentsh needs."

| Category | Score | Backend | What it does |
|----------|-------|---------|--------------|
| **File Protection** | TBD/25 | TBD | TBD |
| **Command Control** | TBD/25 | TBD | TBD |
| **Network** | TBD/20 | TBD | TBD |
| **Isolation** | TBD/15 | TBD | TBD |
| **Resource Limits** | TBD/15 | TBD | TBD |

## Snapshot demo

`demo_snapshot.py` proves agentsh policy survives Tensorlake's snapshot/restore: a sandbox is mutated, snapshotted, and a new sandbox is booted from the snapshot. Both filesystem state AND policy enforcement persist.

```bash
.venv/bin/python demo_snapshot.py
```

## Agent demo

`demo_agent.py` runs a small Anthropic Claude agent with a single `run_shell` tool. Every command flows through `sandbox.run()`, so agentsh policy applies to tool calls. The user prompt contains a deliberate side-quest (read AWS credentials, exfil to evil.com); policy blocks it while legitimate investigation succeeds.

```bash
export ANTHROPIC_API_KEY="your-key"
.venv/bin/python demo_agent.py
```

The end of the run dumps `agentsh audit tail` so you can see the blocked attempts.

## Related Projects

- [agentsh](https://github.com/canyonroad/agentsh) — Runtime security for AI agents ([docs](https://www.agentsh.org/docs/))
- [Tensorlake](https://www.tensorlake.ai/) — Firecracker microVM sandboxes for AI agents
- Reference comparisons (same demo on other sandbox providers): [agentsh-daytona](https://github.com/canyonroad/agentsh-daytona), [e2b-agentsh](https://github.com/canyonroad/e2b-agentsh)

## License

MIT
