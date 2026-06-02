# agentsh + Tensorlake

Runtime security governance for AI agents using [agentsh](https://github.com/canyonroad/agentsh) v0.20.3 with [Tensorlake](https://www.tensorlake.ai/) Firecracker microVM sandboxes.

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
| Firecracker microVM isolation | Command + exec control (seccomp-execve + shell shim) |
| Sub-second cold-start | File I/O policy (FUSE + seccomp-notify + ptrace) |
| Snapshot, clone, resume | Domain egress control (DNS proxy + ptrace `connect`) |
| Per-call resource sizing | Signal control + capability-drop |
| | Cloud metadata blocking |
| | Environment variable filtering |
| | Secret detection and redaction (DLP) |
| | Bash builtin interception (BASH_ENV) |
| | LLM request auditing |
| | Complete audit logging |

See [What's actually enforced (and how strong)](#whats-actually-enforced-and-how-strong) below for the verified strength of each layer — this table is the capability list, not a claim that every backend is at full strength on this base (e.g. eBPF network and FUSE soft-delete are not active on Tensorlake's current kernel).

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

# Run the security test grid (detect + command / network / file policy checks)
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
├── build_image.py        # Python Image() builder; registers agentsh-sandbox-v0_20_3-i1
├── config.yaml           # agentsh server runtime config
├── default.yaml          # agentsh policy rules
├── example.py            # security grid + capability discovery
├── demo_snapshot.py      # snapshot/restore preserves policy
├── demo_agent.py         # Anthropic agent loop with run_shell tool
└── DETECT.md             # Verbatim agentsh detect output + security assessment
```

## Testing

`example.py` opens with a `CAPABILITY DISCOVERY (agentsh detect)` section, then exercises each enforcement layer:

- **Allowed operations** — whoami, id, pwd, ls, version, read a seeded workspace file, env wrapper
- **Command policy** — `sudo`, `su root -c`, `kill -9 1`, and wrapped/absolute forms (`env sudo`, `nice sudo`, `/usr/bin/sudo`) all blocked
- **Network policy** — `https://evil.com` blocked at the DNS proxy; `https://pypi.org` allowed
- **File policy** — read `/etc/hostname` allowed; `/etc/shadow`, `/etc/sudoers`, writes to `/etc` and `/usr/bin`, and `cp`/`mkdir` into `/etc` all denied; writes to `/tmp` and `/workspace` allowed

Every check passed on v0.20.3. See [What's actually enforced (and how strong)](#whats-actually-enforced-and-how-strong) for the strength of each layer and [`DETECT.md`](./DETECT.md) for the full capture.

```bash
.venv/bin/python example.py
```

## Protection Score

agentsh v0.20.3 inside a Tensorlake Firecracker microVM scores **80/100** on `agentsh detect`. Compared with v0.19.2 (85/100), the **isolation score went from 0/15 to 15/15** — the new `tensorlake/ubuntu-systemd` base runs the workload non-root, so capability-drop (all 41 caps dropped) is now active. That gain is offset by the network *detect* score dropping to 0/20 because this base's kernel lacks `CONFIG_DEBUG_INFO_BTF` (no eBPF) — **network policy still enforces via the agentsh DNS proxy**, the score just doesn't count the kernel backend. Full output is committed in [`DETECT.md`](./DETECT.md).

| Category | Score | Backend | What it does |
|----------|-------|---------|--------------|
| **File Protection** | 25/25 | FUSE + seccomp-notify (+ ptrace) | File syscalls intercepted on every workload-spawned process. |
| **Command Control** | 25/25 | shim + seccomp-execve + ptrace | Active via the agentsh shell shim. sudo/su/kill/etc. blocked. |
| **Network** | 0/20 | DNS proxy (eBPF unavailable — no kernel BTF) | **Enforced anyway**: evil.com blocked, allowlisted domains pass. Score reflects missing kernel eBPF, not missing enforcement. |
| **Resource Limits** | 15/15 | cgroups v2 via delegated `agentsh.slice` | CPU/memory/process limits enforced per-session. |
| **Isolation** | 15/15 | capability-drop (41/41 caps dropped) | Workload runs non-root with no capabilities. Only PID-namespace isolation still missing (host namespace). |

## What's actually enforced (and how strong)

agentsh enforces through **two independent kernel mechanisms** that back each other up — neither relies on the agent cooperating:

- **seccomp (user-notify).** `shim_install=auto` installs the session's seccomp + Landlock filters on each command's own process *before* `execve`, so the filter is inherited down the fork/exec chain. `seccomp-execve` gates which binaries may run (exec-path control); `seccomp-notify` suspends `openat`/`stat` and asks the agentsh server for a verdict. It's kernel-mediated, per-command, and can't be turned off from userland once `no_new_privs` is set (filter inheritance is tracked by the unforgeable `/proc/self/status` `Seccomp_filters:` count).
- **ptrace.** The agentsh server (root, via `CAP_SYS_PTRACE`) seizes the workload supervisor (`indexify-supervisor`) with `PTRACE_O_TRACEFORK`, so **every** spawned command — shim or not — is traced for file, network, and signal syscalls.

On top of those sit the policy/governance features that work regardless of kernel backends: DLP secret redaction, the LLM proxy, environment-variable filtering, and complete audit logging.

### Strength scorecard (verified on v0.20.3)

| Threat | Mechanism | Strength |
|--------|-----------|----------|
| Read secrets / system files (`/etc/shadow`, creds) | seccomp-notify + ptrace + FUSE | **Strong** |
| Write / destroy system files (`/etc`, `/usr/bin`) | seccomp-notify + ptrace | **Strong** |
| Exec a path-denied binary (`kill`, `nc`, …) | **seccomp-execve** + ptrace | **Strong** — holds even opaque-wrapped or direct-exec |
| Kill init / signal abuse (`kill -9 1`) | ptrace signal + exec-deny | **Strong** |
| Run as non-root with no capabilities | capability-drop | **Strong** |
| Secret leakage in command output | DLP redaction | **Strong** |
| Complete audit trail of every action | audit log | **Strong** |
| Exfiltrate to a blocked **domain** | DNS proxy | **Good** |
| Exfiltrate to a raw **IP** (no DNS lookup) | ptrace `connect()` (no eBPF on this kernel) | **Partial** |
| Run a name-denied but path-allowed binary (`sudo`/`su`) | shim shellc derivation | **Leaky** — opaque-wrapping or direct exec bypasses it |
| Recover an `rm`'d workspace file | FUSE soft-delete | **Not active** on this base |
| Enumerate host processes | — | **Not isolated** (host PID namespace) |

### Honest limits

- **agentsh is governance, not the isolation boundary.** It runs *inside* the VM; the hard boundary is Firecracker. Shimmed commands execute *as root inside agentsh's own session*, so policy blocks the obvious self-sabotage (writing `/etc/agentsh`, killing init) but a determined root-level adversary has surface to probe agentsh — which is precisely what the microVM contains. **Firecracker contains; agentsh governs.**
- **Network control is DNS-centric here.** eBPF can't load (this base's kernel lacks `CONFIG_DEBUG_INFO_BTF`), so kernel-level connect/bind filtering is gone. Domain-based egress control via the DNS proxy still works (`evil.com` is blocked); raw-IP egress is weaker (only ptrace `connect()` interception). A BTF-enabled kernel restores the eBPF backend.
- **Command-*name* denies are evadable.** `block-shell-escape` (sudo/su) is evaluated at the shim's shellc layer, so opaque-wrapping (`echo x | sudo …`) or a direct non-bash exec slips it. Exec-*path* control (seccomp) is **not** affected — that's why `kill` stays blocked everywhere but `sudo` doesn't. Set `seccomp.shellc.opaque: "deny"` to harden the demo, or — the real fix — enforce command-name denies at the ptrace execve layer in agentsh.
- **Everything kernel-level rests on `CAP_SYS_PTRACE` + `no_new_privs`.** The current shape keeps both for the root agentsh service while the workload drops all caps; if the platform ever strips `CAP_SYS_PTRACE` from agentsh, file/signal/network enforcement degrades.

> **Why `whoami` is `root` inside a command.** `tensorlake/ubuntu-systemd` runs `sb.run()` as the non-root user `tl-user`, but the shim routes each shimmed command into the agentsh server's root session (with a FUSE-mounted workspace). The workload process tree still drops all 41 capabilities — which is why capability-drop scores. `build_image.py` therefore uses `sudo` for privileged build steps and a `tl-user`-owned `/workspace`. See [`DETECT.md`](./DETECT.md).

## How the demos invoke commands

Three practical constraints in agentsh shape how every `sb.run(...)` call must look:

1. **Pass `env=AGENTSH_ENV` on every call.** Tensorlake's exec API does not source `/etc/environment`, so the shim's `AGENTSH_SHIM_FORCE` and `AGENTSH_SERVER` do not reach the shim's environment otherwise. Without them the shim falls through to plain bash and policy is not enforced. The demos define a module-level `AGENTSH_ENV = {…}` (with `HOME=/home/tl-user`) and pass it on every `sb.run(...)`.
2. **Opaque scripts now run.** On v0.20.3 (`seccomp.shellc.opaque=enforce` + ptrace), `bash -c` payloads with pipes, redirects, `&&`, globs, or `https://` URLs execute and stay file/network policy-checked — the old "no metacharacters" constraint is gone. One caveat: opaque-wrapping bypasses *command-name* deny rules (`echo x | sudo whoami` runs as root); file/network/signal policy still apply. Set `seccomp.shellc.opaque: "deny"` to revert to strict behavior. See [`DETECT.md`](./DETECT.md).
3. **`Sandbox.run` parameter is `timeout=`, not `timeout_secs=`.** Mixing them silently disables the per-command timeout.

## For Tensorlake Engineers

With the non-root `tensorlake/ubuntu-systemd` base, **capability-drop is now active** (the workload runs as `tl-user` with all 41 caps dropped), closing half of the old isolation gap. Two items remain:

1. **PID namespace isolation (+5 pts).** Run sandbox containers in a private PID namespace (`unshare -p` or runtime equivalent) so the agent process cannot enumerate host processes. Currently the sandbox runs in the host PID namespace and can see `indexify-supervisor`.
2. **eBPF network backend (+20 detect pts).** The base's kernel is built without `CONFIG_DEBUG_INFO_BTF=y`, so agentsh's eBPF `cgroup_sock_addr` programs can't load and `agentsh detect` scores network 0/20. Network policy still enforces via the DNS proxy, but rebuilding the base kernel with `CONFIG_DEBUG_INFO_BTF=y` (and ideally `CONFIG_DEBUG_INFO_BTF_MODULES=y`) would restore the eBPF backend. Landlock-network additionally needs kernel 6.7+ (ABI v4).

Both are base-image / runtime configuration changes; agentsh cannot apply them from inside the running process.

**Caveat:** the file-policy enforcement depends on the agentsh server keeping `CAP_SYS_PTRACE`. The current shape is already the clean one — the workload (`tl-user`) drops all caps while the agentsh systemd service runs as root with `CAP_SYS_PTRACE`.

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
