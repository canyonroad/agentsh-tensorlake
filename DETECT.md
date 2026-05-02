# `agentsh detect` Capture — Tensorlake Firecracker microVM

**Captured:** 2026-05-01 against `agentsh-sandbox-v0_19_0-i2` on Tensorlake Cloud.
**agentsh version:** `0.19.0+bcc7067`
**Kernel:** `Linux tl-sbx 6.8.0-106-generic #106-Ubuntu SMP PREEMPT_DYNAMIC Fri Mar 6 07:58:08 UTC 2026 x86_64`

Refresh this file when the agentsh version or Tensorlake's microVM kernel changes.

## `agentsh detect` output (verbatim)

```text
Platform:         linux
Security Mode:    full
Protection Score: 85/100

FILE PROTECTION                          25/25
  fuse                 ✓  fusermount       file interception, soft-delete, redirect
  landlock             ✓  ABI v5           kernel path restrictions
  seccomp-notify       ✓                   openat/stat enforcement
  active backend:    landlock

COMMAND CONTROL                          25/25
  seccomp-execve       ✓                   execve interception
  ptrace               ✓                   syscall tracing
  active backend:    seccomp-execve

NETWORK                                  20/20
  ebpf                 ✓  cgroup_sock_addr network monitoring
  landlock-network     ✓                   TCP bind/connect filtering
  active backend:    ebpf

RESOURCE LIMITS                          15/15
  cgroups-v2           ✓  top-level: own cgroup missing controllers [cpu]; using /sys/fs/cgroup/agentsh.slice
  active backend:    cgroups-v2

ISOLATION                                0/15
  pid-namespace        -  host namespace   process isolation
  capability-drop      -  process retains full CapPrm and CapBnd (41/41 caps) privilege reduction

CAPABILITIES
  capabilities_drop        -
  cgroups_v2               ✓
  cgroups_v2_io_available  -
  cgroups_v2_mode          top-level
  cgroups_v2_own_cgroup    /sys/fs/cgroup/system.slice/indexify-supervisor.service
  cgroups_v2_reason        own cgroup missing controllers [cpu]; using /sys/fs/cgroup/agentsh.slice
  cgroups_v2_slice_dir     /sys/fs/cgroup/agentsh.slice
  ebpf                     ✓
  file_enforcement         landlock
  fuse                     ✓
  fuse_mount_method        fusermount
  landlock                 ✓
  landlock_abi             ✓ (v5)
  landlock_network         ✓
  pid_namespace            -
  ptrace                   ✓
  seccomp                  ✓
  seccomp_basic            ✓
  seccomp_user_notify      ✓

TIPS
  pid-namespace: Process isolation unavailable (+15 pts)
    -> Run in a PID namespace (docker run --pid=host or unshare -p)
  capability-drop: Process retains full Linux capabilities (privilege reduction inactive) (+15 pts)
    -> Start the process with a reduced capability set using systemd CapabilityBoundingSet= + User=, docker run --cap-drop=ALL, or an unprivileged user.

Run 'agentsh detect config' to generate an optimized configuration.
```

## Score interpretation

| Category | Score | Verdict |
|----------|-------|---------|
| **File Protection** | 25/25 | All three backends available (fuse + landlock + seccomp-notify); landlock is the active enforcer. |
| **Command Control** | 25/25 | seccomp-execve and ptrace both available; seccomp-execve is active. |
| **Network** | 20/20 | eBPF and landlock-network both available; eBPF (`cgroup_sock_addr`) is active. |
| **Resource Limits** | 15/15 | cgroups v2 available via delegated `/sys/fs/cgroup/agentsh.slice` (Tensorlake's `indexify-supervisor.service` cgroup is missing the `cpu` controller, so agentsh uses its own slice). |
| **Isolation** | 0/15 | No PID namespace (host namespace), no capability-drop (process retains all 41/41 caps). |
| **Total** | **85/100** | All security backends agentsh needs are available; only isolation features are missing. |

## Known issues (deferred upstream)

This image build hit two integration problems that are NOT closed in this commit:

### 1. `sb.run` does not propagate `/etc/environment`

Tensorlake's exec API spawns commands without sourcing `/etc/environment`, so `AGENTSH_SHIM_FORCE=1` and `AGENTSH_SERVER` set via `Image.env()` do not reach the shim's environment. Without `AGENTSH_SHIM_FORCE=1`, the shim falls through to plain bash (no enforcement) when invoked without a TTY (which is Tensorlake's default).

**Workaround in caller code:** every `sb.run(...)` must pass `env={'AGENTSH_SHIM_FORCE': '1', 'AGENTSH_SERVER': 'http://127.0.0.1:18080', 'PATH': '...'}` explicitly. The current demos (`example.py`, `demo_snapshot.py`, `demo_agent.py`) do NOT do this and therefore will NOT see policy enforcement.

### 2. Shim session lifecycle is unstable when invoked under `AGENTSH_SHIM_FORCE=1`

With `AGENTSH_SHIM_FORCE=1` set, the shim activates correctly and creates a session, but every command request returns one of:
- `session "session-..." no longer exists (cache invalidated); retry your command`
- `agentsh: command denied by policy (rule=shellc-opaque-script)` (a v0.19.0 built-in rule that blocks `bash -c "<arbitrary script>"` patterns regardless of policy file content)

Both errors mean even legitimate commands like `bash -c whoami` return non-zero exit. The behavior is intermittent between the two errors — likely a race between session creation and the shim's first request.

**Likely root cause:** the shim creates a fresh session per invocation (since each `sb.run` is a new process), and that session interacts poorly with the server's session cache and with the new `shellc-` built-in rules.

### 3. `Sandbox.run` parameter naming

Tensorlake's `Sandbox.run(command, args, env, working_dir, timeout)` uses `timeout=` (a `float`), not `timeout_secs`. The current demos pass `timeout_secs=` which is silently ignored. Functionally not load-bearing in write-only mode; needs fixing before any live run.

## Build-process gotchas (closed in this commit)

For the next person who tries to build a similar image:

1. **`.env()` writes to `/etc/environment` via `sh -c "printf >> /etc/environment"`.** This RUN must execute BEFORE the shim install — otherwise the redirect to /etc gets blocked by agentsh's own runtime FUSE policy on the build VM.
2. **`sandbox.ptrace` with `unix_sockets` requires execve-only tracing.** Either disable `unix_sockets` (we did) or set `ptrace.trace.network=false`.
3. **agentsh's debian package does NOT ship a systemd unit.** Tensorlake's exec API does not trigger the shim's lazy server-start path because `/bin/sh` is dash (not bash, the shim). We installed a custom systemd unit at `/etc/systemd/system/agentsh.service` and enabled it manually.
4. **Tensorlake's image builder does not support multi-line heredocs in `.run()`.** Use `printf '%s\n' '...' '...'` patterns to write multi-line files.

## Recommended next steps

- **Upstream** issues 1 and 2 to the agentsh team. The shim needs a Tensorlake-compatible mode (or Tensorlake's exec API needs to forward `/etc/environment`).
- Once enforcement reaches commands, fix `Sandbox.run` parameter naming in `example.py`, `demo_snapshot.py`, `demo_agent.py` (`timeout_secs` → `timeout`), and add the `env={...}` to every test call.
- Re-run `python example.py` against the working image, and update this file's score table from the live output.
