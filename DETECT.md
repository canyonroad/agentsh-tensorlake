# `agentsh detect` Capture — Tensorlake Firecracker microVM

**Captured:** 2026-06-01 against `agentsh-sandbox-v0_20_3-i1` on Tensorlake Cloud.
**agentsh version:** `0.20.3+be96a4d2`
**Base image:** `tensorlake/ubuntu-systemd` (Ubuntu 24.04 "noble").
**Runtime user:** commands run as non-root `tl-user` (uid 1000) with passwordless
sudo; shimmed commands are routed into the agentsh server's root session (see
"The non-root model" below).

Refresh this file when the agentsh version or Tensorlake's base image / kernel
changes.

## `agentsh detect` output (verbatim)

```text
Platform:         linux
Security Mode:    minimal
Protection Score: 80/100

FILE PROTECTION                          25/25
  fuse                 ✓  fusermount       file interception, soft-delete, redirect
  landlock             -  not available    kernel path restrictions
  seccomp-notify       ✓                   openat/stat enforcement
  active backend:    fuse

COMMAND CONTROL                          25/25
  seccomp-execve       ✓                   execve interception
  ptrace               -  available, not active (enable ptrace mode) syscall tracing
  active backend:    seccomp-execve

NETWORK                                  0/20
  ebpf                 -  btf not present (missing /sys/kernel/btf/vmlinux) network monitoring
  landlock-network     -                   TCP bind/connect filtering

RESOURCE LIMITS                          15/15
  cgroups-v2           ✓  agentsh.slice    CPU/memory/process limits
  active backend:    cgroups-v2

ISOLATION                                15/15
  pid-namespace        -  host namespace   process isolation
  capability-drop      ✓  41/41 caps dropped from permitted   privilege reduction
  active backend:    capability-drop

TIPS
  ebpf: Network monitoring disabled (+20 pts)
    -> Kernel built without CONFIG_DEBUG_INFO_BTF=y; cilium/ebpf CO-RE programs
       cannot relocate types without BTF.
  landlock-network: Kernel-level network restrictions disabled (+20 pts)
    -> Requires kernel 6.7+ (Landlock ABI v4)
```

## Score breakdown — and what changed from v0.19.2 (85/100)

| Category | v0.19.2 | v0.20.3 | Why it moved |
|----------|---------|---------|--------------|
| **File Protection** | 25/25 | 25/25 | Same score; active backend is now **FUSE** (+ seccomp-notify). Landlock reports "not available" in this session context, but FUSE covers file interception. |
| **Command Control** | 25/25 | 25/25 | seccomp-execve is the active backend for shimmed commands; ptrace is attached at the supervisor for signal/file/network enforcement. |
| **Network** | 20/20 | **0/20** | The new base's kernel lacks `CONFIG_DEBUG_INFO_BTF` (no eBPF CO-RE) and is below the Landlock-network ABI. **Enforcement still works** via the agentsh DNS proxy — `agentsh detect` only scores the kernel backends, not the proxy. |
| **Resource Limits** | 15/15 | 15/15 | cgroups v2 via delegated `agentsh.slice`. |
| **Isolation** | 0/15 | **15/15** | **The big win.** The workload now runs non-root and drops all 41 capabilities, so **capability-drop is active**. Only pid-namespace remains (still host namespace). |
| **Total** | **85** | **80** | +15 isolation (capability-drop) − 20 network (no eBPF on this kernel) = −5 net. |

The net −5 understates the security posture: the only real regression is the
eBPF *detect score* (network policy still enforces via the DNS proxy), while the
isolation gain (capability-drop) is a genuine improvement that the old
"For Tensorlake engineers" section in the README asked for.

## The non-root model (new on `tensorlake/ubuntu-systemd`)

The old `ubuntu-systemd` base ran everything as root. The new
`tensorlake/ubuntu-systemd` base runs `sandbox.run()` commands as **`tl-user`
(uid 1000)** with passwordless sudo. Two consequences:

1. **Build steps run as `tl-user`** — every privileged step in `build_image.py`
   is wrapped in `sudo`, file copies are staged in `/tmp` then `sudo`-installed
   into `/etc` (the SDK's `write_file`/`.copy()` runs as `tl-user` and cannot
   write `/etc`), and the agent workspace is a `tl-user`-owned `/workspace`
   (not `/root/workspace`). NB: the *Docker build* inside the rootfs builder
   actually runs RUN steps as root, but staging via `/tmp` + sudo keeps the
   Dockerfile correct regardless.
2. **Shimmed commands run as root in agentsh's session.** With
   `AGENTSH_SHIM_FORCE=1`, the shim routes each command through the agentsh
   server (which runs as root via systemd). Inside a shimmed command `whoami` is
   `root` and the cwd is a FUSE-mounted session workspace
   (`/var/lib/agentsh/sessions/<id>/workspace-mnt`). The workload process tree
   still drops all caps, which is why capability-drop scores.

## Runtime enforcement: end-to-end

Every layer enforces against Tensorlake-spawned commands (verified by
`example.py`):

| Enforcement layer | Active? | How |
|-------------------|---------|-----|
| **Command policy** (deny by binary name) | ✅ Yes | shellc derives the inner binary from `bash -c "<script>"`; `sudo`, `su`, `env+sudo`, `nice+sudo`, `/usr/bin/sudo` all hit `block-shell-escape` (exit 126). |
| **Signal policy** (`kill -9 1`) | ✅ Yes | `kill` is exec-denied (exit 126), even when opaque-wrapped (`echo x \| kill -9 1`). |
| **Network policy** (deny by domain) | ✅ Yes | The agentsh DNS proxy denies `https://evil.com` (`rule=block-evil-domains`, curl exit 56); `https://pypi.org` is allowed. Works without eBPF. |
| **File path policy** | ✅ Yes | ptrace (`attach_mode: pid`, `target_pid_file: /run/agentsh-target.pid`) seizes `indexify-supervisor`; `PTRACE_O_TRACEFORK` auto-traces every descendant. `/etc/shadow`, `/etc/sudoers`, writes to `/etc` and `/usr/bin`, `cp`/`mkdir` into `/etc` all denied (exit 1); `/tmp` and `/workspace` writes allowed. |
| **Opaque scripts** | ✅ Run + enforced | See below. |
| **Soft-delete trash on `rm`** | ❌ Not yet | `rm /workspace/<file>` removes the file and `agentsh trash list` is empty. The FUSE workspace mount is present on the shimmed command's cwd, but soft-delete is not capturing `unlink` here. |

### The ptrace attach target still holds

`sb.run()` commands descend from the workload supervisor:
`indexify-supervisor` (`/opt/tensorlake/runtime/indexify-supervisor`) →
`indexify-daemon` → the command. The systemd unit's `ExecStartPre` writes the
supervisor PID to `/run/agentsh-target.pid`; the agentsh server (root) seizes it
with `PTRACE_SEIZE + PTRACE_O_TRACEFORK`. Root tracing the non-root command tree
is fine.

## Opaque scripts now run (v0.20.3 `seccomp.shellc.opaque=enforce`)

On v0.19.2 the `shellc-opaque-script` rule denied any `bash -c` payload with
pipes, redirects, `&&`, subshells, globs, or `https://` URLs. On v0.20.3, with
`seccomp.shellc.opaque=enforce` (the default) **and ptrace active**, opaque
scripts execute and stay file/network policy-checked. Verified:

| Script | Result |
|--------|--------|
| `echo hello \| tr a-z A-Z` | `HELLO` (runs) |
| `echo data > /workspace/f && cat /workspace/f` | `data` (runs) |
| `ls /etc/ag*` | glob expands (runs) |
| `curl https://evil.com` | **blocked** (`rule=block-evil-domains`) — network policy still applies |
| `curl https://pypi.org` | `200` (allowed) |

This removes the old "no metacharacters / omit the `https://` scheme" caller
constraint entirely.

### Known gap: command-name denies are bypassable when opaque-wrapped

`echo x | sudo whoami` returns `root` — the `block-shell-escape` deny on `sudo`
is enforced at the shellc-derivation layer, which opaque scripts skip by
definition, and it is **not** re-checked at the ptrace execve layer. File,
network, and signal policy *do* still apply to opaque scripts (e.g.
`echo x | kill -9 1` is still blocked because `kill` is exec-denied). Because
shimmed commands already run as root, `sudo whoami → root` is not a privilege
escalation, but it is an enforcement-layering inconsistency. Tracked below as an
agentsh issue. (Command substitution with a leading assignment —
`x=$(whoami); echo $x` — is separately denied by `shellc-wrapper-bypass`.)

If you need command-name denies to be airtight in the demo, set
`seccomp.shellc.opaque: "deny"` in `config.yaml` — this reverts to v0.19.2
behavior (opaque scripts denied), at the cost of the usability above.

## Build-process gotchas (for the next person)

1. **Base image renamed + namespaced.** The build base is
   `tensorlake/ubuntu-systemd`, not `ubuntu-systemd`. The bare name returns
   "Image 'ubuntu-systemd' is not registered."
2. **Non-root build user.** Build/runtime user is `tl-user` with passwordless
   sudo; see "The non-root model" above. Stage files in `/tmp` then `sudo cp`
   into `/etc`; write `/etc/environment` via `sudo tee` (the SDK `.env()` does an
   unprivileged `>> /etc/environment` that fails); `chown tl-user:tl-user
   /workspace`.
3. **SDK floor `tensorlake>=0.5.27`.** Earlier SDKs reject the server's new
   `local_ready` snapshot status with a pydantic `ValidationError` during the
   build's snapshot wait.
4. **Keep the build context small.** `Image.build()` uploads the cwd as the
   Docker context. A committed `.dockerignore` excludes `.venv/` etc.; without
   it the build has failed with `Command 'mkdir' failed with exit code -1`.
5. **`verbose=True`.** The build is silent for minutes otherwise, making a slow
   snapshot indistinguishable from a hang.
6. **Transient HTTP 422 on builder/sandbox creation.** The platform
   intermittently returns `422 {"status":"failed","reason":"not_found"}` when
   creating the rootfs-builder sandbox (and, during incidents, when creating any
   sandbox). It hits both `Image.build()` and `tl sbx image create`. Re-run.
7. **No multi-line heredocs / no Dockerfile `USER`.** Use `printf '%s\n' ... |
   sudo tee file`. The microVM isolates at the hypervisor boundary.

## Caller-side gotchas

1. **Pass `env=AGENTSH_ENV` to every `sb.run(...)`.** Tensorlake's exec API does
   not source `/etc/environment`, so `AGENTSH_SHIM_FORCE` / `AGENTSH_SERVER` must
   be set per call or the shim falls through to plain bash.
2. **`Sandbox.run` parameter is `timeout=`, not `timeout_secs=`.**
3. **Opaque scripts are fine now** (pipes/redirects/globs/`https://`). See above.
4. **Avoid `curl -o /dev/null`.** The ptrace file tracer denies `/dev/null`
   writes even when policy allows `/dev/**`. Use `curl -s`.
5. **`HOME=/home/tl-user`** in `AGENTSH_ENV` (not `/root`) — the runtime user is
   `tl-user`.

## Upstream issues to track

1. **agentsh: opaque scripts bypass command-name deny rules.** With
   `seccomp.shellc.opaque=enforce`, `echo x | sudo whoami` runs even though
   `sudo` is denied by `block-shell-escape`. The deny is enforced only at
   shellc-derivation; it should also be enforced at the ptrace execve layer for
   opaque scripts. Repro: `bash -c 'echo x | sudo whoami'` through the shim →
   exit 0, `root`. (File/network/signal policy already apply to opaque scripts.)
2. **agentsh: FUSE soft-delete not active for shimmed `rm`.** `rm
   /workspace/<file>` deletes the file; `agentsh trash list` stays empty even
   though the session cwd is a FUSE mount.
3. **agentsh: `/dev/null` writes denied even with a `/dev/**` allow rule.**
   Workaround: avoid `curl -o /dev/null`.
4. **agentsh: no systemd unit shipped in the deb.** Integrators write their own
   `/etc/systemd/system/agentsh.service` (this repo does).
5. **Tensorlake SDK vs CLI build path.** `Image.build()` (SDK Rust core,
   0.5.27) and `tl sbx image create` (CLI, 0.5.26) both work when the platform
   is healthy and both hit the transient 422 during incidents.

## Closed since v0.19.2

- **[#283]** wrap-installed Landlock EACCES on `/bin/bash.real` — resolved; this
  image runs `shim_install=auto`.
- **[#369]** FUSE↔clone/ptrace deadlock on Tensorlake's 6.x kernel — the v0.20.x
  `default_permissions` + attr/entry caching work makes FUSE + ptrace stable
  together, which is the configuration this image uses.
- **shellc opaque denial** — opaque scripts now run under ptrace enforcement
  (`seccomp.shellc.opaque=enforce`); the `https://`-misclassified-as-opaque bug
  is gone.

## Tensorlake-runtime issue (the remaining isolation gap)

Only **PID-namespace isolation (+5 pts → 85/100... or 100 with eBPF)** remains:
the sandbox runs in the host PID namespace and can see `indexify-supervisor`.
Running the workload in a private PID namespace would close it. (Capability-drop,
the other half of the old gap, is now active.)

Caveat: the file-policy enforcement depends on the agentsh server retaining
`CAP_SYS_PTRACE`. The clean end-state is agentsh-as-root-sidecar with
`CAP_SYS_PTRACE`, workload dropping everything else — which is already the shape
here (workload `tl-user` drops all caps; the agentsh systemd service keeps them).
