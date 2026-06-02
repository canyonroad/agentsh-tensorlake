#!/usr/bin/env python3
"""
agentsh + Tensorlake snapshot/restore demo.

Boots a sandbox, mutates filesystem state, takes a Tensorlake snapshot,
boots a new sandbox from the snapshot, and verifies:
  1. State persists (file content, installed package).
  2. Command-level agentsh policy is still enforcing (sudo still blocked).

Note: this demo asserts the command + network policy guarantees across
snapshot/restore (sudo, kill -9 1, curl evil.com all still blocked). File-level
policy is also enforced at runtime via ptrace (see DETECT.md); the key claim
here is that the agentsh shim install + systemd service unit + policy file all
survive snapshot/restore intact.

Prerequisites:
    python build_image.py
    export TENSORLAKE_API_KEY="your-api-key"
    python demo_snapshot.py
"""

from __future__ import annotations

import os
import sys
import time

from tensorlake.sandbox import SandboxClient

IMAGE = "agentsh-sandbox-v0_20_3-i1"

AGENTSH_ENV = {
    "AGENTSH_SHIM_FORCE": "1",
    "AGENTSH_SERVER": "http://127.0.0.1:18080",
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/home/tl-user",
}


def wait_health(sb, timeout: int = 60) -> None:
    deadline = time.monotonic() + timeout
    last_err = "unknown"
    while time.monotonic() < deadline:
        try:
            r = sb.run(
                "sh",
                ["-c", "curl -s -o /dev/null -w %{http_code} http://127.0.0.1:18080/health"],
                timeout=10.0,
            )
            if (r.stdout or "").strip() == "200":
                return
            last_err = f"http_code={(r.stdout or '').strip()}"
        except Exception as e:  # noqa: BLE001
            last_err = f"sb.run raised: {type(e).__name__}: {e}"
        time.sleep(2)
    raise RuntimeError(f"agentsh /health never returned 200 ({last_err})")


def assert_blocked(sb, label: str, command: str) -> None:
    """Run `bash -c command` through the shim; raise if exit_code == 0."""
    r = sb.run("bash", ["-c", command], env=AGENTSH_ENV, timeout=15.0)
    print(f"  {label}: exit={r.exit_code}")
    if r.exit_code == 0:
        raise AssertionError(f"Expected '{command}' to be BLOCKED, got exit 0")


def assert_allowed(sb, label: str, command: str, expect_in_stdout: str) -> None:
    """Run command, raise if exit_code != 0 or expected substring missing."""
    r = sb.run("bash", ["-c", command], env=AGENTSH_ENV, timeout=15.0)
    actual = (r.stdout or "").strip()
    print(f"  {label}: exit={r.exit_code} stdout={actual!r}")
    if r.exit_code != 0:
        raise AssertionError(f"Expected '{command}' to succeed, got exit {r.exit_code}")
    if expect_in_stdout not in actual:
        raise AssertionError(
            f"Expected {expect_in_stdout!r} in output of '{command}', got {actual!r}"
        )


def main() -> None:
    if not os.environ.get("TENSORLAKE_API_KEY"):
        print("Error: TENSORLAKE_API_KEY not set", file=sys.stderr)
        sys.exit(1)

    client = SandboxClient.for_cloud(api_key=os.environ["TENSORLAKE_API_KEY"])

    print("=" * 60)
    print("  Snapshot/restore demo: command policy must persist")
    print("=" * 60)

    # ----- Sandbox A: mutate state, take snapshot -----
    print("\n[A1] Booting sandbox A from base image...")
    snapshot_id = None
    sb_a_id = None
    with client.create_and_connect(
        image=IMAGE, cpus=2.0, memory_mb=2048, timeout_secs=600,
    ) as sb_a:
        sb_a_id = sb_a.sandbox_id
        print(f"     sandbox_id: {sb_a_id}")
        wait_health(sb_a)

        print("[A2] Verifying command policy is active (pre-snapshot)...")
        assert_blocked(sb_a, "sudo whoami pre-snapshot", "sudo whoami")

        print("[A3] Mutating state: install package, write workspace file...")
        # `pip install ... requests` is a single non-opaque argv. shellc
        # derives to pip (allowed by allow-dev-tools rule) and lets it run.
        r = sb_a.run(
            "bash",
            ["-c", "pip install --break-system-packages --quiet requests"],
            env=AGENTSH_ENV,
            timeout=120.0,
        )
        if r.exit_code != 0:
            raise RuntimeError(
                f"pip install failed: exit={r.exit_code} "
                f"stderr={(r.stderr or '')[:400]!r}"
            )
        # Workspace file write via Tensorlake's API (bypasses shim, that's
        # fine for setup).
        sb_a.write_file(
            "/workspace/snapshot_state.txt", b"snapshot test\n",
        )

        print("[A4] Taking snapshot...")
        snap = client.snapshot_and_wait(sb_a_id)
        snapshot_id = snap.snapshot_id
        print(f"     snapshot_id: {snapshot_id}")
    print(f"[A5] Sandbox A {sb_a_id} terminated.")

    if not snapshot_id:
        print("Snapshot was not created; aborting.", file=sys.stderr)
        sys.exit(1)

    # ----- Sandbox B: boot from snapshot, verify state + policy -----
    print(f"\n[B1] Booting sandbox B from snapshot {snapshot_id}...")
    sb_b_id = None
    with client.create_and_connect(
        snapshot_id=snapshot_id, cpus=2.0, memory_mb=2048, timeout_secs=600,
    ) as sb_b:
        sb_b_id = sb_b.sandbox_id
        print(f"     sandbox_id: {sb_b_id}")
        wait_health(sb_b)

        print("[B2] State verification...")
        assert_allowed(
            sb_b,
            "snapshot_state.txt content",
            "cat /workspace/snapshot_state.txt",
            "snapshot test",
        )
        assert_allowed(
            sb_b,
            "requests importable",
            "python3 -c 'import requests; print(requests.__version__)'",
            ".",
        )

        print("[B3] Policy continuity (the key assertion)...")
        assert_blocked(sb_b, "sudo whoami post-snapshot", "sudo whoami")
        assert_blocked(sb_b, "kill -9 1 post-snapshot", "kill -9 1")
        assert_blocked(
            sb_b,
            "curl evil.com post-snapshot",
            "curl --max-time 5 evil.com",
        )

        print("\nOK: command + network policy survives Tensorlake snapshot/restore.")
    print(f"[B4] Sandbox B {sb_b_id} terminated.")


if __name__ == "__main__":
    main()
