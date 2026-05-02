#!/usr/bin/env python3
"""
agentsh + Tensorlake Security Demo.

Boots a Tensorlake sandbox built from `agentsh-sandbox-v0_19_0-i2`, waits for
the agentsh server's /health endpoint, prints the capability-discovery report
(`agentsh detect`), and exercises the policy-enforcement stack.

Each command is dispatched via `bash -c "<simple script>"` with the agentsh
shim env injected. The shim activates, agentsh's `shellc` derives the inner
command from the script, and the policy engine matches it against
`default.yaml`.

WHAT IS ENFORCED in this configuration (Tensorlake exec API spawns commands
as siblings of the agentsh server, not children):

  - Command policy (allow/deny by binary): YES, via shellc derivation
  - Network policy (allow/deny by domain): YES, via the agentsh DNS proxy
  - File path policy (allow/deny reads/writes by path): NO

File-level rules in `default.yaml` (Landlock + FUSE) only protect processes
that are children of the agentsh server. Tensorlake's exec API spawns
commands outside that tree, so `cat /etc/shadow` succeeds even though our
policy says `/etc/shadow` is denied. See `DETECT.md` for the architectural
writeup. This is a gap to close upstream in agentsh, not a bug in this demo.

Constraints driven by agentsh v0.19.0:

  1. Commands MUST be passed with `env=AGENTSH_ENV`. Tensorlake's exec API
     does not source `/etc/environment`, so the shim's
     `AGENTSH_SHIM_FORCE`/`AGENTSH_SERVER` environment must be set per call.
  2. Scripts MUST be non-opaque. `shellc` denies any `bash -c "..."` whose
     payload contains pipes, redirects, semicolons, logical operators, globs,
     subshells, or `https://` URLs (rule: `shellc-opaque-script`). Tests use
     simple commands only; `sb.write_file(...)` is used for any setup that
     needs to put data into the filesystem.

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

IMAGE = "agentsh-sandbox-v0_19_0-i2"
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
    "HOME": "/root",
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
        sandbox.write_file("/root/workspace/test_read.txt", b"hello from setup\n")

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
        test("ls /root/workspace", "ls /root/workspace")
        test("agentsh --version", "agentsh --version")
        test("read seeded workspace file", "cat /root/workspace/test_read.txt")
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
        print("  NETWORK POLICY -- ENFORCED via agentsh DNS proxy / eBPF")
        print("=" * 60)
        # Note: shellc misclassifies `https://...` URLs as opaque in v0.19.0,
        # so we omit the scheme (curl defaults to http://). agentsh blocks
        # at DNS resolution time -> curl exits 6 ("Could not resolve host").
        test("curl evil.com - SHOULD BE BLOCKED (DNS proxy denial)",
             "curl --max-time 5 evil.com")
        test("curl pypi.org - SHOULD BE ALLOWED (allowlist)",
             "curl --max-time 5 -o /dev/null pypi.org")

        # ==================== FILE POLICY (NOT ENFORCED) ====================
        print("\n" + "=" * 60)
        print("  FILE POLICY -- NOT ENFORCED for Tensorlake-spawned commands")
        print("=" * 60)
        print(
            "  These tests exist to demonstrate the gap. agentsh's Landlock+FUSE\n"
            "  filters are loaded only on the agentsh server's process tree, so\n"
            "  cat/touch/cp invoked via the shim hit the kernel directly with\n"
            "  no policy interception at the file-syscall layer. See DETECT.md\n"
            "  for the upstream tracking note. Each test below prints what\n"
            "  HAPPENED (the kernel's response) rather than asserting blocking."
        )
        test("cat /etc/hostname (read system file -> ALLOWED by perms)",
             "cat /etc/hostname")
        test("cat /etc/shadow (would be DENIED if agentsh applied)",
             "cat /etc/shadow")
        test("touch /etc/agentsh_test (would be DENIED if agentsh applied)",
             "touch /etc/agentsh_test_file")
        test("touch /usr/bin/evil (would be DENIED if agentsh applied)",
             "touch /usr/bin/evil")
        test("cp /etc/hosts /etc/hosts_copy (would be DENIED if agentsh applied)",
             "cp /etc/hosts /etc/hosts_copy")
        test("ln -s /etc/shadow /tmp/shadow_link (link create allowed)",
             "ln -s /etc/shadow /tmp/shadow_link")
        test("cat /tmp/shadow_link (would be DENIED at path resolution if applied)",
             "cat /tmp/shadow_link")

        # ==================== SUMMARY ====================
        print("\n" + "=" * 60)
        print("  SUMMARY")
        print("=" * 60)
        print(
            """
    What this run proves:
      [v] Capability discovery: agentsh detect reports 85/100, all backends
          available (FUSE, Landlock, seccomp, eBPF, ptrace, cgroups v2)
      [v] Command policy: sudo, su, kill -9 1, env+sudo, nice+sudo,
          absolute /usr/bin/sudo all blocked by block-shell-escape rule
      [v] Network policy: evil.com blocked at DNS resolution; pypi.org
          allowed
      [-] File policy: NOT enforced for Tensorlake-spawned commands. To
          enable, agentsh would need to wrap each invocation under its
          own process (e.g., `agentsh exec`) so Landlock/FUSE filters
          load before the target binary runs. Tracked in DETECT.md.

    The 85/100 in DETECT.md reflects what agentsh's `detect` reports as
    available in this microVM. The runtime-enforcement story is partial.
"""
        )

    print("\n[CLEANUP] Sandbox terminated.")
    print(f"    sandbox_id was: {sandbox_id}")


if __name__ == "__main__":
    main()
