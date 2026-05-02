# `agentsh detect` Capture — Tensorlake Firecracker microVM

**Captured:** 2026-05-01 against `agentsh-sandbox-v0_19_0-i3` on Tensorlake Cloud.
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
  cgroups-v2           ✓  agentsh.slice    CPU/memory/process limits
  active backend:    cgroups-v2

ISOLATION                                0/15
  pid-namespace        -  host namespace   process isolation
  capability-drop      -  41/41 caps       privilege reduction
```

## Score breakdown

| Category | Score | Verdict |
|----------|-------|---------|
| **File Protection** | 25/25 | All three backends available; **runtime enforcement via ptrace** (see below). |
| **Command Control** | 25/25 | seccomp-execve and ptrace both available; runtime enforcement via the agentsh shim. |
| **Network** | 20/20 | eBPF + landlock-network available; runtime enforcement via the agentsh DNS proxy. |
| **Resource Limits** | 15/15 | cgroups v2 via delegated `/sys/fs/cgroup/agentsh.slice`. |
| **Isolation** | 0/15 | No PID namespace (host namespace), no capability-drop (process retains all 41/41 caps). |
| **Total** | **85/100** | All security backends agentsh needs are available; only isolation features are missing. |

## Runtime enforcement: end-to-end

Every layer in the policy enforces against Tensorlake-spawned commands:

| Enforcement layer | Active for sandbox.run() commands? | How |
|-------------------|--------------------------------------|-----|
| **Command policy** (allow/deny by binary name) | ✅ Yes | The agentsh shell shim (`/bin/bash`, `/bin/sh`) intercepts every command, asks the server for a decision, and `shellc` derives the inner binary from `bash -c "<simple script>"`. |
| **Network policy** (allow/deny by domain) | ✅ Yes | agentsh's DNS proxy intercepts hostname resolution; denied domains return synthetic NXDOMAIN. eBPF cgroup_sock_addr also filters connect/bind. |
| **File path policy** (deny reads/writes by path) | ✅ Yes | The ptrace tracer (`attach_mode: pid`, `target_pid_file: /run/agentsh-target.pid`) attaches to the indexify-supervisor process; `PTRACE_O_TRACEFORK` auto-attaches to every descendant including all sandbox-SDK-spawned commands. agentsh's syscall handler intercepts `openat`, `unlink`, etc. and returns EACCES on policy violations. |
| **Soft-delete trash** | ❌ Not yet | FUSE workspace mount is on the agentsh server's process tree, not on the workload's path. `rm` works at the kernel level. Could be closed by either (a) running the workload under a FUSE-mounted root, or (b) implementing soft-delete in the ptrace `unlink` handler. |

This is the model the agentsh ptrace-support spec describes for AWS Fargate (`SYS_PTRACE` + `pidMode: task`). It works equally well for Tensorlake (Firecracker microVM with `CAP_SYS_PTRACE` and shared host PID namespace) and probably for any sandbox-SDK environment that gives agentsh both of those.

## Build-process gotchas (for reference)

For the next person who tries to build a similar image:

1. **`Image.env()` must run BEFORE the shim install.** Tensorlake's `.env()` is implemented as `sh -c "printf >> /etc/environment"`. After the shim takes over, that redirect to `/etc` gets blocked. Order: install packages → copy policy/config → set env vars → set workdir → install shim (last `.run()`).
2. **`sandbox.ptrace` with `unix_sockets` requires execve-only tracing.** Either set `unix_sockets.enabled: false` (we did) or set `ptrace.trace.network: false`.
3. **The agentsh debian package does NOT ship a systemd unit.** We install one at `/etc/systemd/system/agentsh.service`. The unit's `ExecStartPre` writes the indexify-supervisor PID to `/run/agentsh-target.pid` so the ptrace tracer can attach to the workload root.
4. **Tensorlake's image builder does not handle multi-line heredocs in `.run()`.** Use `printf '%s\n' '...' '...' > file` patterns to write multi-line files.
5. **Tensorlake's image builder does not support the Dockerfile `USER` directive.** Sandbox runs as root in the microVM; document that Firecracker isolates at the hypervisor boundary.

## Caller-side gotchas

When invoking commands via the SDK so the agentsh shim activates:

1. **Pass `env=AGENTSH_ENV` to every `sb.run(...)`.** Tensorlake's exec API does NOT source `/etc/environment`, so `AGENTSH_SHIM_FORCE` and `AGENTSH_SERVER` set by `Image.env()` do not reach the shim's environment. Without them the shim falls through to plain bash.
2. **`Sandbox.run` parameter is `timeout`, NOT `timeout_secs`.** The other sibling parameter (on `create_and_connect`) IS `timeout_secs`. Mixing them silently disables the per-command timeout.
3. **Avoid opaque scripts.** agentsh v0.19.0's `shellc-opaque-script` rule denies any `bash -c "..."` whose payload contains pipes, redirects (`>`, `>>`, `2>&1`), semicolons, logical operators (`&&`, `||`), subshells (`(...)`, `$(...)`), variable expansion (`$VAR`, `%{var}`), globs (`*.go`), or — bug — `https://` URLs. Use simple positional commands or split into multiple `sb.run` calls. Use `sb.write_file(...)` for file setup that needs a redirect.
4. **Avoid `curl -o /dev/null`.** The ptrace file tracer denies writes to `/dev/null` even when the policy allows `/dev/**` (separate upstream issue tracked in agentsh). Use `curl -s` (silent, body to stdout) instead.

## Upstream issues to track

1. **agentsh: `https://...` URLs misclassified as opaque** by shellc. Workaround: omit the scheme or quote.
2. **agentsh: `/dev/null` writes denied even with `allow-dev-run` rule covering `/dev/**`.** No deny event in audit; possibly a path-resolution edge case in the ptrace file handler. Workaround: avoid `-o /dev/null`.
3. **agentsh: `agentsh session create <name>` rejects policy with `compile policy: undefined variable: HOME`** if HOME isn't passed.
4. **agentsh: no systemd unit shipped in the deb.** Add `systemd/agentsh.service` to the Debian package; integrators currently write their own.
5. **agentsh: shim-loaded Landlock for environments without `CAP_SYS_PTRACE`.** Filed at [canyonroad/agentsh#267](https://github.com/canyonroad/agentsh/issues/267) as a complementary path for restricted environments where ptrace-pid mode isn't available.

## Tensorlake-runtime issues (the 0/15 isolation gap)

Two container-runtime configuration changes would close the isolation gap and bring the score to 100/100:

1. **PID namespace isolation (+5 pts).** Run sandbox containers in a private PID namespace (`unshare -p` or runtime equivalent) so the agent process is PID 1 and cannot enumerate host processes. Currently the sandbox runs in the host PID namespace and can see the indexify-supervisor.
2. **Capability-drop (+10 pts).** Start the sandbox process with a reduced capability set (e.g., `systemd CapabilityBoundingSet=` + `User=`, or `--cap-drop=ALL`). Currently the process retains the full 41/41 Linux capabilities, meaning agentsh's privilege-reduction guarantees are inactive.

Both are container-runtime-level changes; agentsh cannot apply them from inside the running process.

Caveat: if Tensorlake adopts cap-drop (#2), the workload will lose `CAP_SYS_PTRACE` and **the file-policy enforcement described above will stop working** unless agentsh is moved to a privileged sidecar that retains the cap. The cleanest end-state is: agentsh process keeps `CAP_SYS_PTRACE`; workload process drops everything else.
