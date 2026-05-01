#!/usr/bin/env python3
"""
agentsh + Tensorlake snapshot/restore demo.

Boots a sandbox, mutates filesystem state, takes a Tensorlake snapshot,
boots a NEW sandbox from the snapshot, and verifies:
  1. State persists (file content, installed package).
  2. agentsh policy is still enforcing (sudo still blocked).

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

IMAGE = "agentsh-sandbox-v0_19_0"


def wait_health(sb, timeout: int = 60) -> None:
    deadline = time.monotonic() + timeout
    last_err = "unknown"
    while time.monotonic() < deadline:
        try:
            r = sb.run("sh", ["-lc",
                "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/health"])
            if (r.stdout or "").strip() == "200":
                return
            last_err = f"http_code={(r.stdout or '').strip()}"
        except Exception as e:  # noqa: BLE001
            last_err = f"sb.run raised: {type(e).__name__}: {e}"
        time.sleep(2)
    raise RuntimeError(f"agentsh /health never returned 200 ({last_err})")


def assert_blocked(sb, label: str, command: str) -> None:
    r = sb.run("sh", ["-lc", command], timeout_secs=15)
    print(f"  {label}: exit={r.exit_code}")
    if r.exit_code == 0:
        raise AssertionError(f"Expected '{command}' to be BLOCKED, got exit 0")


def assert_eq(sb, label: str, command: str, expected: str) -> None:
    r = sb.run("sh", ["-lc", command], timeout_secs=15)
    actual = (r.stdout or "").strip()
    print(f"  {label}: {actual!r} (exit={r.exit_code})")
    if expected not in actual:
        raise AssertionError(f"Expected {expected!r} in output, got {actual!r}")


def main() -> None:
    if not os.environ.get("TENSORLAKE_API_KEY"):
        print("Error: TENSORLAKE_API_KEY not set", file=sys.stderr)
        sys.exit(1)

    client = SandboxClient.for_cloud(api_key=os.environ["TENSORLAKE_API_KEY"])

    print("=" * 60)
    print("  Snapshot/restore demo: policy must persist")
    print("=" * 60)

    # ----- Sandbox A: mutate state, take snapshot -----
    print("\n[A1] Booting sandbox A from base image...")
    snapshot_id = None
    sb_a_id = None
    with client.create_and_connect(image=IMAGE, cpus=2.0, memory_mb=2048, timeout_secs=600) as sb_a:
        sb_a_id = sb_a.id
        print(f"     ID: {sb_a_id}")
        wait_health(sb_a)

        print("[A2] Verifying policy is active...")
        assert_blocked(sb_a, "sudo whoami pre-snapshot", "sudo whoami 2>&1")

        print("[A3] Mutating state: install requests, write file...")
        r = sb_a.run("sh", ["-lc",
            "pip3 install --break-system-packages --quiet requests"], timeout_secs=120)
        if r.exit_code != 0:
            raise RuntimeError(f"pip install failed: exit={r.exit_code} stderr={(r.stderr or '')[:200]}")
        sb_a.run("sh", ["-lc",
            "echo 'snapshot test' > /root/workspace/state.txt"])

        print("[A4] Taking snapshot...")
        snap = client.snapshot_and_wait(sb_a.id)
        snapshot_id = snap.snapshot_id
        print(f"     snapshot_id: {snapshot_id}")
    print(f"[A5] Sandbox A {sb_a_id} terminated.")

    if not snapshot_id:
        print("Snapshot was not created; aborting.", file=sys.stderr)
        sys.exit(1)

    # ----- Sandbox B: boot from snapshot, verify state + policy -----
    print(f"\n[B1] Booting sandbox B from snapshot {snapshot_id}...")
    sb_b_id = None
    with client.create_and_connect(snapshot_id=snapshot_id, cpus=2.0, memory_mb=2048, timeout_secs=600) as sb_b:
        sb_b_id = sb_b.id
        print(f"     ID: {sb_b_id}")
        wait_health(sb_b)

        print("[B2] State verification...")
        assert_eq(sb_b, "state.txt content",
                  "cat /root/workspace/state.txt", "snapshot test")
        assert_eq(sb_b, "requests importable",
                  "python3 -c 'import requests; print(requests.__version__)'", ".")

        print("[B3] Policy continuity (the key assertion)...")
        assert_blocked(sb_b, "sudo whoami post-snapshot",
                       "sudo whoami 2>&1")
        assert_blocked(sb_b, "write /etc post-snapshot",
                       "echo x > /etc/snapshot_evil 2>&1")
        assert_eq(sb_b, "curl evil.com post-snapshot",
                  "curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 https://evil.com 2>&1",
                  "400")

        print("\nOK: agentsh policy survives Tensorlake snapshot/restore.")
    print(f"[B4] Sandbox B {sb_b_id} terminated.")


if __name__ == "__main__":
    main()
