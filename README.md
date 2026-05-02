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

# Run the security test grid (52 tests across 8 sections)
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

agentsh v0.19.0 inside a Tensorlake Firecracker microVM scores **85/100** on `agentsh detect`. Every security backend agentsh needs (FUSE, Landlock, seccomp, ptrace, eBPF, cgroups v2) is available; only PID-namespace isolation and capability-drop are missing. Full output is committed in [`DETECT.md`](./DETECT.md).

| Category | Score | Backend | What it does |
|----------|-------|---------|--------------|
| **File Protection** | 25/25 | landlock (active) + fuse + seccomp-notify | Available; not yet enforced for Tensorlake-spawned commands. See "Runtime enforcement" below. |
| **Command Control** | 25/25 | seccomp-execve (active) + ptrace | Active via the agentsh shell shim. sudo/su/kill/etc. are blocked. |
| **Network** | 20/20 | eBPF `cgroup_sock_addr` (active) + landlock-network | Active via the agentsh DNS proxy. evil.com is blocked, allowlisted domains pass. |
| **Resource Limits** | 15/15 | cgroups v2 via delegated `agentsh.slice` | CPU/memory/process limits enforced per-session. |
| **Isolation** | 0/15 | none — host PID namespace, full 41/41 capabilities | Gap; see "For Tensorlake Engineers" below. |

## Runtime enforcement: what works, what doesn't

The 85/100 score reports what agentsh's `detect` finds *available* in the kernel — it does not by itself mean every command run via `sandbox.run(...)` is policed. As wired up in this repo:

| Layer | Enforced? | Note |
|-------|-----------|------|
| Command policy (`sudo`, `su`, `kill`, `nc`, `ssh`, …) | ✅ Yes | shellc-derive in the shim parses simple non-opaque scripts and matches the inner binary against `default.yaml`. |
| Network policy (allowed/denied domains) | ✅ Yes | agentsh's DNS proxy and eBPF cgroup_sock_addr filter outbound traffic. |
| File path policy (deny reads/writes by path) | ❌ No | Landlock + FUSE filters are loaded only on the agentsh server's process tree. Tensorlake's exec API spawns commands as siblings of the agentsh server, so file syscalls aren't intercepted. `cat /etc/shadow` succeeds. |
| Soft-delete trash on `rm` | ❌ No | Same root cause as file policy. |

This is **not specific to Tensorlake** — it's how agentsh v0.19.0's runtime model works: the agent is meant to be a child of agentsh (e.g., spawned via `agentsh exec`). When the agent (or in our case Tensorlake's exec API) launches commands directly, only the shim's command-level policy applies. The detect output and the run logs in this repo are honest about this gap so it can be closed upstream. Full architectural writeup in [`DETECT.md`](./DETECT.md).

## How the demos invoke commands

Two practical constraints in agentsh v0.19.0 shape how every `sb.run(...)` call must look:

1. **Pass `env=AGENTSH_ENV` on every call.** Tensorlake's exec API does not source `/etc/environment`, so the shim's `AGENTSH_SHIM_FORCE` and `AGENTSH_SERVER` set by `Image.env()` do not reach the shim's environment. Without them the shim falls through to plain bash and policy is not enforced. The demos define a module-level `AGENTSH_ENV = {…}` and pass it on every `sb.run(...)`.
2. **Use simple non-opaque commands.** `shellc-opaque-script` (a built-in agentsh rule) denies any `bash -c "..."` whose payload contains pipes, redirects (`>`, `2>&1`), semicolons, logical operators (`&&`, `||`), subshells, variable expansion, globs, or `https://` URLs (a known agentsh bug — see `DETECT.md`). The demos use simple positional commands and rely on `sb.write_file(...)` for any file setup that needs a redirect.
3. **`Sandbox.run` parameter is `timeout=`, not `timeout_secs=`.** Mixing them silently disables the per-command timeout.

## For Tensorlake Engineers

The 0/15 isolation score is the only gap on the runtime detection side. The following sandbox runtime changes would close it:

1. **PID namespace isolation (+5 pts).** Run sandbox containers in a private PID namespace (`unshare -p` or runtime equivalent) so the agent process is PID 1 and cannot enumerate host processes. Currently the sandbox runs in the host PID namespace and can see the indexify-supervisor.
2. **Capability-drop (+10 pts).** Start the sandbox process with a reduced capability set (e.g., `systemd CapabilityBoundingSet=` + `User=`, or `--cap-drop=ALL`). Currently the process retains the full 41/41 Linux capabilities, meaning agentsh's privilege-reduction guarantees are inactive.

Both are container-runtime configuration changes; agentsh cannot apply them from inside the running process.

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
