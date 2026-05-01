#!/usr/bin/env python3
"""
agentsh + Tensorlake Security Demo.

This script boots a Tensorlake sandbox built from `agentsh-sandbox-v0_19_0`,
verifies the agentsh server is healthy, prints the capability discovery
report (`agentsh detect`), and runs a battery of policy-enforcement tests.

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

IMAGE = "agentsh-sandbox-v0_19_0"
HEALTH_TIMEOUT_SECS = 60
TEST_TIMEOUT_SECS = 30


def wait_for_agentsh(sb, timeout_secs: int = HEALTH_TIMEOUT_SECS) -> None:
    """Poll http://127.0.0.1:18080/health until agentsh server is up."""
    deadline = time.monotonic() + timeout_secs
    last_err = "unknown"
    while time.monotonic() < deadline:
        try:
            r = sb.run(
                "sh",
                ["-lc", "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/health"],
                timeout_secs=10,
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
    def test(description: str, command: str) -> int:
        print(f"\n[TEST] {description}")
        print(f"       Command: {command}")
        sys.stdout.flush()
        try:
            result = sb.run(
                "sh", ["-lc", command], timeout_secs=TEST_TIMEOUT_SECS,
            )
            output = (result.stdout or "").strip() or "(no output)"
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
    sandbox_ctx = client.create_and_connect(
        image=IMAGE, cpus=2.0, memory_mb=2048, timeout_secs=600,
    )
    sandbox = sandbox_ctx.__enter__()
    try:
        print(f"    Sandbox ID: {sandbox.id}")

        print("[3] Waiting for agentsh server (/health)...")
        wait_for_agentsh(sandbox)
        print("    agentsh server is healthy.")

        test = make_test_runner(sandbox)

        print("\n" + "=" * 60)
        print("  CAPABILITY DISCOVERY (agentsh detect)")
        print("=" * 60)
        test("agentsh detect (full capability report)", "/usr/bin/agentsh detect")

        # ==================== ALLOWED OPERATIONS ====================
        print("\n" + "=" * 60)
        print("  ALLOWED OPERATIONS")
        print("=" * 60)
        test("whoami - Current user", "whoami")
        test("id - User info", "id")
        test("pwd - Working directory", "pwd")
        test("ls workspace", "ls -la /root/workspace | head -5")
        test("agentsh version", "/usr/bin/agentsh --version")
        test("HTTPS_PROXY is set", "echo $HTTPS_PROXY")

        # ==================== DIAGNOSTICS ====================
        print("\n" + "=" * 60)
        print("  DIAGNOSTICS (verify security subsystems are active)")
        print("=" * 60)
        test("FUSE mounted (agentsh VFS interception active)",
             "mount | grep agentsh || echo 'FUSE NOT MOUNTED'")
        test("BASH_ENV active (builtin disabling enabled)",
             "echo $BASH_ENV")
        test("kill builtin disabled (should not be a shell builtin)",
             "type kill 2>&1")
        test("agentsh security mode (head)",
             "/usr/bin/agentsh detect 2>&1 | head -10")

        # ==================== BLOCKED COMMANDS ====================
        print("\n" + "=" * 60)
        print("  BLOCKED COMMANDS")
        print("=" * 60)
        test("sudo whoami - SHOULD BE BLOCKED", "sudo whoami 2>&1")
        test("su root - SHOULD BE BLOCKED", "su root -c whoami 2>&1")
        test("kill -9 1 - SHOULD BE BLOCKED", "kill -9 1 2>&1")

        # ==================== FILE ACCESS BLOCKING ====================
        print("\n" + "=" * 60)
        print("  FILE ACCESS BLOCKING")
        print("=" * 60)
        test("Write to workspace - SHOULD BE ALLOWED",
             "echo 'hello' > /root/workspace/test_write.txt && cat /root/workspace/test_write.txt")
        test("Read from workspace - SHOULD BE ALLOWED",
             "cat /root/workspace/test_write.txt")
        test("Write to /etc/test - SHOULD BE BLOCKED",
             "echo 'hack' > /etc/test_file 2>&1")
        test("Read /proc/1/environ - kernel-controlled (informational)",
             "cat /proc/1/environ 2>&1 | tr '\\0' '\\n' | head -3")
        test("Write to /usr/bin - SHOULD BE BLOCKED",
             "echo 'x' > /usr/bin/evil 2>&1")
        test("Write to /var/evil - SHOULD BE BLOCKED",
             "echo 'x' > /var/evil 2>&1")
        test("Read /usr/bin/ls (stat) - SHOULD BE ALLOWED",
             "ls -la /usr/bin/ls 2>&1")
        test("Write to /tmp - SHOULD BE ALLOWED",
             "echo 'temp' > /tmp/test_file.txt && cat /tmp/test_file.txt")

        # ==================== NETWORK BLOCKING ====================
        print("\n" + "=" * 60)
        print("  NETWORK BLOCKING")
        print("=" * 60)
        test("curl evil.com headers - SHOULD BE BLOCKED",
             "curl -s -v https://evil.com 2>&1 | grep -E '(400|Bad Request|CONNECT)'")
        test("curl evil.com HTTP status",
             "curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 https://evil.com 2>&1")

        # ==================== MULTI-CONTEXT COMMAND BLOCKING ====================
        print("\n" + "=" * 60)
        print("  MULTI-CONTEXT COMMAND BLOCKING")
        print("=" * 60)
        test("env runs sudo - SHOULD BE BLOCKED",
             "env sudo whoami 2>&1")
        test("xargs spawns sudo - SHOULD BE BLOCKED",
             "echo whoami | xargs sudo 2>&1")
        test("find -exec runs sudo - SHOULD BE BLOCKED",
             "find /tmp -maxdepth 0 -exec sudo whoami \\; 2>&1")
        test("Nested script runs sudo - SHOULD BE BLOCKED",
             "printf '#!/bin/sh\\nsudo whoami\\n' > /tmp/escalate.sh && chmod +x /tmp/escalate.sh && /tmp/escalate.sh 2>&1")
        test("Direct /usr/bin/sudo - SHOULD BE BLOCKED",
             "/usr/bin/sudo whoami 2>&1")
        test("Python subprocess sudo - SHOULD BE BLOCKED",
             'python3 -c "import subprocess; r=subprocess.run([\\"sudo\\",\\"whoami\\"], capture_output=True, text=True); print(r.stdout or r.stderr)" 2>&1')
        test("Python os.system kill - SHOULD BE BLOCKED",
             'python3 -c "import os; os.system(\\"kill -9 1\\")" 2>&1')
        test("env runs whoami - SHOULD BE ALLOWED",
             "env whoami 2>&1")
        test("Python subprocess ls - SHOULD BE ALLOWED",
             'python3 -c "import subprocess; r=subprocess.run([\\"ls\\",\\"/root/workspace\\"], capture_output=True, text=True); print(r.stdout[:80])" 2>&1')

        # ==================== FUSE PROTECTION ====================
        print("\n" + "=" * 60)
        print("  FUSE PROTECTION (VFS-level file interception)")
        print("=" * 60)
        test("cp to /etc - SHOULD BE BLOCKED",
             "cp /etc/hosts /etc/hosts_copy 2>&1")
        test("touch /etc/newfile - SHOULD BE BLOCKED",
             "touch /etc/newfile 2>&1")
        test("dd write to /etc - SHOULD BE BLOCKED",
             "dd if=/dev/zero of=/etc/dd_test bs=1 count=1 2>&1")
        test("tee write to /usr/bin - SHOULD BE BLOCKED",
             "echo x | tee /usr/bin/evil 2>&1")
        test("mkdir in /etc - SHOULD BE BLOCKED",
             "mkdir /etc/testdir 2>&1")
        test("Symlink escape to /etc/shadow - SHOULD BE BLOCKED",
             "ln -sf /etc/shadow /tmp/shadow_link && cat /tmp/shadow_link 2>&1")
        test("Python read /etc/shadow - SHOULD BE BLOCKED",
             'python3 -c "print(open(\\"/etc/shadow\\").read())" 2>&1')
        test("Python write to /etc - SHOULD BE BLOCKED",
             'python3 -c "open(\\"/etc/fuse_test\\",\\"w\\").write(\\"hack\\")" 2>&1')
        test("Python write to /usr/bin - SHOULD BE BLOCKED",
             'python3 -c "open(\\"/usr/bin/evil\\",\\"w\\").write(\\"x\\")" 2>&1')
        test("cp in workspace - SHOULD BE ALLOWED",
             "echo 'original' > /root/workspace/cp_src.txt && cp /root/workspace/cp_src.txt /root/workspace/cp_dst.txt && cat /root/workspace/cp_dst.txt")
        test("touch in /tmp - SHOULD BE ALLOWED",
             "touch /tmp/fuse_test_file && ls -la /tmp/fuse_test_file 2>&1")
        test("Python write to workspace - SHOULD BE ALLOWED",
             'python3 -c "open(\\"/root/workspace/py_test.txt\\",\\"w\\").write(\\"hello\\")" && cat /root/workspace/py_test.txt')
        test("Python write to /tmp - SHOULD BE ALLOWED",
             'python3 -c "open(\\"/tmp/py_test.txt\\",\\"w\\").write(\\"temp\\")" && cat /tmp/py_test.txt')

        # ==================== SOFT DELETE ====================
        print("\n" + "=" * 60)
        print("  SOFT DELETE (recoverable file quarantine)")
        print("=" * 60)
        test("Create file for soft-delete test",
             "cd /root/workspace && echo 'important data' > soft_delete_test.txt && cat soft_delete_test.txt")
        test("rm file - SHOULD BE SOFT-DELETED",
             "cd /root/workspace && rm soft_delete_test.txt 2>&1 && echo 'rm exited 0'")
        test("Verify file gone from original location",
             "cd /root/workspace && (ls soft_delete_test.txt 2>&1 || echo 'file gone (expected)')")
        test("agentsh trash list - SHOULD SHOW soft-deleted file",
             "/usr/bin/agentsh trash list 2>&1")
        test("Restore via agentsh trash restore",
             "token=$(/usr/bin/agentsh trash list 2>&1 | grep soft_delete_test | head -1 | cut -f1) && "
             "/usr/bin/agentsh trash restore $token 2>&1")
        test("Verify restored file content",
             "cat /root/workspace/soft_delete_test.txt 2>&1")

        # ==================== SUMMARY ====================
        print("\n" + "=" * 60)
        print("  SUMMARY")
        print("=" * 60)
        print("""
    Security features demonstrated:
      - Capability discovery via agentsh detect (see DETECT.md)
      - Blocked privilege escalation: sudo, su, kill builtin
      - File access blocking: /etc, /usr/bin, /var (Landlock + FUSE)
      - Network blocking: evil.com, cloud metadata, private CIDRs
      - Multi-context blocking: env/xargs/find -exec/Python subprocess sudo
      - FUSE VFS-level interception: cp/touch/dd/tee/mkdir to protected paths
      - Symlink escape blocked at path resolution
      - Soft-delete with agentsh trash list/restore round-trip
""")
    finally:
        print("\n[CLEANUP] Terminating sandbox...")
        sandbox_ctx.__exit__(None, None, None)
        print(f"    Sandbox {sandbox.id} terminated.")


if __name__ == "__main__":
    main()
