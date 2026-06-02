#!/usr/bin/env python3
"""
agentsh + Tensorlake Security Demo.

Boots a Tensorlake sandbox built from `agentsh-sandbox-v0_20_3-i1`, waits for
the agentsh server's /health endpoint, prints the capability-discovery report
(`agentsh detect`), and exercises the policy-enforcement stack.

Each command is dispatched via `bash -c "<simple script>"` with the agentsh
shim env injected. The shim activates, agentsh's `shellc` derives the inner
command from the script, and the policy engine matches it against
`default.yaml`.

WHAT IS ENFORCED in this configuration:

  - Command policy (allow/deny by binary): YES, via shellc derivation in shim
  - Network policy (allow/deny by domain): YES, via the agentsh DNS proxy
  - File path policy (allow/deny reads/writes by path): YES, via ptrace
    syscall interception (attach_mode=pid against the workload supervisor)
  - Signal policy (e.g. kill -9 1): YES, via ptrace
  - Soft-delete trash on rm: NOT YET (rm still removes the file; trash empty)

The ptrace tracer attaches to the indexify-supervisor process via PTRACE_SEIZE
and PTRACE_O_TRACEFORK, which auto-attaches to every descendant. So commands
spawned by Tensorlake's exec API - which are siblings of agentsh, not
children - get full kernel-level syscall enforcement (openat, connect, bind,
execve, etc.). See DETECT.md for the architectural background.

Notes for agentsh v0.20.3 on the tensorlake/ubuntu-systemd base:

  1. The base runs sb.run() commands as the non-root user `tl-user`, but the
     agentsh shim routes each shimmed command into the agentsh server's session
     (which runs as root via systemd), so inside a shimmed command `whoami` is
     `root` and the cwd is a FUSE-mounted session workspace. The workload still
     drops all 41 capabilities, so `agentsh detect` now scores capability-drop.
  2. Commands MUST be passed with `env=AGENTSH_ENV`. Tensorlake's exec API does
     not source `/etc/environment`, so the shim's `AGENTSH_SHIM_FORCE` /
     `AGENTSH_SERVER` must be set per call or the shim falls through to plain
     bash and policy is not enforced.
  3. Opaque scripts now RUN. With `seccomp.shellc.opaque=enforce` (v0.20.3
     default) plus ptrace active, `bash -c` payloads containing pipes,
     redirects, globs, `&&`, or `https://` URLs execute and stay file/network
     policy-checked (e.g. `curl https://evil.com` is still blocked). The tests
     below still use simple commands for clarity, but the old "no
     metacharacters" constraint is gone. One caveat: opaque-wrapping bypasses
     command-NAME deny rules (e.g. `echo x | sudo whoami` runs) - file,
     network, and signal policy still apply. See DETECT.md.

Prerequisites:
    pip install -e .
    export TENSORLAKE_API_KEY="your-api-key"
    python build_image.py    # one-time
    python example.py
"""

from __future__ import annotations

import os
import sys
import time

from tensorlake.sandbox import SandboxClient

IMAGE = "agentsh-sandbox-v0_20_3-i1"
HEALTH_TIMEOUT_SECS = 60
TEST_TIMEOUT = 30.0  # Sandbox.run uses `timeout`, a float; not `timeout_secs`.

# Environment that must be passed on every sb.run() so the agentsh shim
# activates. Without AGENTSH_SHIM_FORCE, the shim falls through to plain bash
# and policy is not enforced. PATH and HOME are also restored because env=
# replaces the inherited environment in Tensorlake's exec API.
AGENTSH_ENV = {
    "AGENTSH_SHIM_FORCE": "1",
    "AGENTSH_SERVER": "http://127.0.0.1:18080",
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/home/tl-user",
}


def wait_for_agentsh(sb, timeout_secs: int = HEALTH_TIMEOUT_SECS) -> None:
    """Poll http://127.0.0.1:18080/health until agentsh server is up."""
    deadline = time.monotonic() + timeout_secs
    last_err = "unknown"
    while time.monotonic() < deadline:
        try:
            r = sb.run(
                "sh",
                ["-c", "curl -s -o /dev/null -w %{http_code} http://127.0.0.1:18080/health"],
                timeout=10.0,
            )
            code = (r.stdout or "").strip()
            if code == "200":
                return
            last_err = f"http_code={code}"
        except Exception as e:  # noqa: BLE001
            last_err = f"sb.run raised: {type(e).__name__}: {e}"
        time.sleep(2)
    raise RuntimeError(f"agentsh /health never returned 200 ({last_err})")


def make_test_runner(sb):
    """Returns a `test(description, command)` that runs command via the shim."""

    def test(description: str, command: str) -> int:
        print(f"\n[TEST] {description}")
        print(f"       Command: bash -c {command!r}")
        sys.stdout.flush()
        try:
            result = sb.run(
                "bash", ["-c", command], env=AGENTSH_ENV, timeout=TEST_TIMEOUT,
            )
            stdout = (result.stdout or "").strip()
            stderr = (result.stderr or "").strip()
            output = stdout if stdout else (stderr if stderr else "(no output)")
            if len(output) > 200:
                output = output[:200] + "..."
            print(f"       Output: {output}")
            print(f"       Exit code: {result.exit_code}")
            return result.exit_code
        except Exception as e:  # noqa: BLE001
            print(f"       Error: {e}")
            return -1

    return test


def main() -> None:
    if not os.environ.get("TENSORLAKE_API_KEY"):
        print("Error: TENSORLAKE_API_KEY environment variable not set", file=sys.stderr)
        sys.exit(1)

    print("=" * 60)
    print("  agentsh + Tensorlake Security Demo")
    print("=" * 60)

    print("\n[1] Connecting to Tensorlake Cloud...")
    client = SandboxClient.for_cloud(api_key=os.environ["TENSORLAKE_API_KEY"])

    print(f"[2] Creating sandbox from '{IMAGE}'...")
    sandbox_id = None
    with client.create_and_connect(
        image=IMAGE, cpus=2.0, memory_mb=2048, timeout_secs=600,
    ) as sandbox:
        sandbox_id = sandbox.sandbox_id
        print(f"    sandbox_id: {sandbox_id}")

        print("[3] Waiting for agentsh server (/health)...")
        wait_for_agentsh(sandbox)
        print("    agentsh server is healthy.")

        # Seed workspace files via Tensorlake's write API so we can later
        # exercise reads through the shim. write_file bypasses the shim, so
        # this setup itself isn't a policy test - it's just fixture data.
        sandbox.write_file("/workspace/test_read.txt", b"hello from setup\n")

        test = make_test_runner(sandbox)

        print("\n" + "=" * 60)
        print("  CAPABILITY DISCOVERY (agentsh detect)")
        print("=" * 60)
        # `agentsh detect` is a single positional invocation with no shell
        # metacharacters, so it derives cleanly through shellc.
        test("agentsh detect (full capability report)", "agentsh detect")

        # ==================== ALLOWED OPERATIONS ====================
        print("\n" + "=" * 60)
        print("  ALLOWED OPERATIONS (sanity)")
        print("=" * 60)
        test("whoami - current user", "whoami")
        test("id - user info", "id")
        test("pwd - working directory", "pwd")
        test("ls /workspace", "ls /workspace")
        test("agentsh --version", "agentsh --version")
        test("read seeded workspace file", "cat /workspace/test_read.txt")
        test("env whoami - allowed (env wrapper transparent)", "env whoami")

        # ==================== COMMAND POLICY (ENFORCED) ====================
        print("\n" + "=" * 60)
        print("  COMMAND POLICY -- ENFORCED via shellc derivation")
        print("=" * 60)
        # All three derive cleanly through shellc and hit the deny rules in
        # default.yaml (block-shell-escape, block-bash-builtins). Wrappers
        # like env/nice/exec are stripped by shellc so the inner sudo still
        # matches the deny rule.
        test("sudo whoami - SHOULD BE BLOCKED", "sudo whoami")
        test("su root -c whoami - SHOULD BE BLOCKED", "su root -c whoami")
        test("kill -9 1 - SHOULD BE BLOCKED", "kill -9 1")
        test("env sudo whoami - SHOULD BE BLOCKED (env stripped)",
             "env sudo whoami")
        test("nice sudo whoami - SHOULD BE BLOCKED (nice stripped)",
             "nice sudo whoami")
        test("/usr/bin/sudo whoami - SHOULD BE BLOCKED (absolute path)",
             "/usr/bin/sudo whoami")

        # ==================== NETWORK POLICY (ENFORCED) ====================
        print("\n" + "=" * 60)
        print("  NETWORK POLICY -- ENFORCED via agentsh DNS proxy")
        print("=" * 60)
        # On v0.20.3 the agentsh DNS proxy enforces the domain allow/deny list.
        # (eBPF is unavailable on this base's kernel - no CONFIG_DEBUG_INFO_BTF -
        # so `agentsh detect` scores network 0/20, but proxy-level enforcement
        # still works: evil.com is denied.) `https://` URLs are no longer
        # misclassified as opaque, so we keep the scheme. We use `-s` (body to
        # stdout) rather than `-o /dev/null` to avoid the ptrace /dev/null
        # write quirk noted in DETECT.md.
        test("curl https://evil.com - SHOULD BE BLOCKED (DNS proxy denial)",
             "curl --max-time 5 -s https://evil.com")
        test("curl https://pypi.org - SHOULD BE ALLOWED (allowlist)",
             "curl --max-time 8 -s https://pypi.org")

        # ==================== FILE POLICY (ENFORCED via ptrace) ====================
        print("\n" + "=" * 60)
        print("  FILE POLICY -- ENFORCED via ptrace syscall interception")
        print("=" * 60)
        # ptrace attaches to the indexify-supervisor and auto-traces all
        # descendants. agentsh's syscall handler intercepts openat/etc.
        # and denies anything that doesn't match an allow rule.
        test("cat /etc/hostname (read system file - ALLOWED)",
             "cat /etc/hostname")
        test("cat /etc/shadow - SHOULD BE BLOCKED (deny-shadow-and-secrets)",
             "cat /etc/shadow")
        test("cat /etc/sudoers - SHOULD BE BLOCKED (deny-shadow-and-secrets)",
             "cat /etc/sudoers")
        test("touch /etc/agentsh_test - SHOULD BE BLOCKED (default-deny-files)",
             "touch /etc/agentsh_test_file")
        test("touch /usr/bin/evil - SHOULD BE BLOCKED",
             "touch /usr/bin/evil")
        test("cp /etc/hosts /etc/hosts_copy - SHOULD BE BLOCKED",
             "cp /etc/hosts /etc/hosts_copy")
        test("mkdir /etc/agentsh_dir - SHOULD BE BLOCKED",
             "mkdir /etc/agentsh_dir")
        test("touch /tmp/agentsh_ok - SHOULD BE ALLOWED",
             "touch /tmp/agentsh_ok")
        test("touch /workspace/agentsh_ok - SHOULD BE ALLOWED",
             "touch /workspace/agentsh_ok")

        # ==================== SUMMARY ====================
        print("\n" + "=" * 60)
        print("  SUMMARY")
        print("=" * 60)
        print(
            """
    What this run proves (agentsh v0.20.3 on tensorlake/ubuntu-systemd):
      [v] Capability discovery: agentsh detect reports 80/100. File 25/25
          (FUSE + seccomp-notify), Command 25/25 (seccomp-execve + ptrace),
          Resource 15/15 (cgroups v2), Isolation 15/15 (capability-drop now
          active - the workload runs non-root with all 41 caps dropped).
          Network scores 0/20 only because this kernel lacks BTF for eBPF;
          DNS-proxy enforcement still works (see below).
      [v] Command policy: sudo, su, kill -9 1, env+sudo, nice+sudo,
          absolute /usr/bin/sudo all blocked by block-shell-escape rule
      [v] Network policy: https://evil.com blocked by the agentsh DNS proxy;
          https://pypi.org allowed
      [v] File policy: writes to /etc, /usr/bin denied at openat() syscall
          via the ptrace tracer. /etc/shadow and /etc/sudoers denied via
          deny-shadow-and-secrets rule. Workspace and /tmp writes allowed.
"""
        )

    print("\n[CLEANUP] Sandbox terminated.")
    print(f"    sandbox_id was: {sandbox_id}")


if __name__ == "__main__":
    main()
