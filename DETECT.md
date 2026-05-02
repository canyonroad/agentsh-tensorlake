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
```

## Score breakdown

| Category | Score | Verdict |
|----------|-------|---------|
| **File Protection** | 25/25 | All three backends available (fuse + landlock + seccomp-notify); landlock is the active enforcer. |
| **Command Control** | 25/25 | seccomp-execve and ptrace both available; seccomp-execve is active. |
| **Network** | 20/20 | eBPF and landlock-network both available; eBPF (`cgroup_sock_addr`) is active. |
| **Resource Limits** | 15/15 | cgroups v2 available via delegated `/sys/fs/cgroup/agentsh.slice`. |
| **Isolation** | 0/15 | No PID namespace (host namespace), no capability-drop (process retains all 41/41 caps). |
| **Total** | **85/100** | All security backends agentsh needs are available; only isolation features are missing. |

## Runtime enforcement: what works, what doesn't

**The 85/100 score reports what `agentsh detect` finds *available* in the kernel — it does not by itself mean every command run via `sandbox.run(...)` is policed.** The runtime enforcement story for Tensorlake-spawned processes is partial:

| Enforcement layer | Works for Tensorlake-spawned commands? | Why |
|-------------------|----------------------------------------|-----|
| **Command policy** (allow/deny by binary name) | ✅ YES | The agentsh shell shim (`/bin/bash`/`/bin/sh`) intercepts every command and consults the agentsh server. shellc-derive parses simple non-opaque scripts and checks the inner binary against `command_rules` in `default.yaml`. |
| **Network policy** (allow/deny by domain) | ✅ YES | agentsh's DNS proxy intercepts hostname resolution; denied domains return a synthetic NXDOMAIN. eBPF cgroup_sock_addr also filters connect/bind. |
| **File path policy** (deny reads/writes by path) | ❌ NO | Landlock and FUSE filters are loaded only on the agentsh server's process tree. Tensorlake's exec API spawns commands as siblings of the agentsh server, not children, so file-syscall interception doesn't apply. `cat /etc/shadow` succeeds. |
| **Soft-delete trash** | ❌ NO | Same reason — FUSE workspace mount is not on the path of Tensorlake-spawned `rm`. |

This gap is **not specific to Tensorlake** — it's how agentsh's runtime model is designed in v0.19.0. agentsh assumes the *agent* is a child of agentsh (e.g., spawned via `agentsh exec`). When the agent (or in our case, Tensorlake's exec API) launches commands directly, only the shim's command-level policy applies. To get the full file-policy story, agentsh would need to wrap each Tensorlake-spawned command (e.g., `agentsh exec -- cat /etc/shadow` instead of `bash -c "cat /etc/shadow"`), which would require restructuring how `sb.run(...)` invokes commands.

## Build-process gotchas (for reference)

For the next person who tries to build a similar image:

1. **`Image.env()` must run BEFORE the shim install.** Tensorlake's `.env()` is implemented as `sh -c "printf >> /etc/environment"`. After the shim takes over, that redirect to /etc gets blocked by agentsh's own runtime FUSE policy on the build VM. Order: install packages → copy policy/config → set env vars → set workdir → install shim (last `.run()`).
2. **`sandbox.ptrace` with `unix_sockets` requires execve-only tracing.** Either set `unix_sockets.enabled: false` (we did) or set `ptrace.trace.network: false`. Without one of these, agentsh fails to start with `sandbox.ptrace with unix_sockets requires execve-only tracing`.
3. **The agentsh debian package does NOT ship a systemd unit.** Tensorlake's exec API does not trigger the shim's lazy server-start path because `/bin/sh` is dash-by-default and shells started by the SDK don't go through the shim auto-start. We install our own systemd unit at `/etc/systemd/system/agentsh.service` and symlink it into `multi-user.target.wants` during the image build.
4. **Tensorlake's image builder does not handle multi-line heredocs in `.run()`.** The transport mangles them. Use `printf '%s\n' '...' '...' > file` patterns to write multi-line files.
5. **Tensorlake's image builder does not support the Dockerfile `USER` directive.** Sandbox runs as root in the microVM; document that Firecracker isolates at the hypervisor boundary.

## Caller-side gotchas

When invoking commands via the SDK so the agentsh shim activates:

1. **Pass `env=AGENTSH_ENV` to every `sb.run(...)`.** Tensorlake's exec API does NOT source `/etc/environment`, so `AGENTSH_SHIM_FORCE` and `AGENTSH_SERVER` set by `Image.env()` do not reach the shim's environment. Without them the shim falls through to plain bash.
2. **`Sandbox.run` parameter is `timeout`, NOT `timeout_secs`.** The other sibling parameter (on `create_and_connect`) IS `timeout_secs`. Mixing them silently disables the per-command timeout.
3. **Avoid opaque scripts.** agentsh v0.19.0's `shellc-opaque-script` rule denies any `bash -c "..."` whose payload contains pipes, redirects (`>`, `>>`, `2>&1`), semicolons, logical operators (`&&`, `||`), subshells (`(...)`, `$(...)`), variable expansion (`$VAR`), globs (`*.go`), or — bug — `https://` URLs. Use simple positional commands or split into multiple `sb.run` calls. Use `sb.write_file(...)` for file setup that needs a redirect.

## Upstream issues to track

1. **agentsh: `https://...` URLs misclassified as opaque.** `bash -c "curl https://evil.com"` returns `shellc-opaque-script` even though the script is a clean two-arg invocation. Workaround: omit the scheme (curl defaults to http://) or quote the URL. File against canyonroad/agentsh.
2. **agentsh: file-policy enforcement does not extend to externally-spawned commands.** Documented above. Either agentsh adds a "policy-everything-via-shim" mode that loads Landlock filters for shim-spawned commands, or sandbox SDK integrations need to invoke `agentsh exec --` instead of `bash -c`.
3. **agentsh: session creation rejects policy with `${HOME}` interpolation if HOME isn't passed.** `agentsh session create demo` without env returns `compile policy: undefined variable: HOME`. Inherited shim sessions don't have this issue.
4. **agentsh: no systemd unit shipped in the deb.** Add a `systemd/agentsh.service` to the Debian package so integrators don't have to write one.

## Tensorlake-runtime issues (the 0/15 isolation gap)

Two container-runtime configuration changes would close the isolation gap and bring the score to 100/100:

1. **PID namespace isolation (+5 pts).** Run sandbox containers in a private PID namespace (`unshare -p` or runtime equivalent) so the agent process is PID 1 and cannot enumerate host processes. Currently the sandbox runs in the host PID namespace and can see the indexify-supervisor.
2. **Capability-drop (+10 pts).** Start the sandbox process with a reduced capability set (e.g., systemd `CapabilityBoundingSet=` + `User=`, or `--cap-drop=ALL`). Currently the process retains the full 41/41 Linux capabilities, meaning agentsh's privilege-reduction guarantees are inactive.

Both are container-runtime-level changes; agentsh cannot apply them from inside the running process.
