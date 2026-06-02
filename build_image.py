#!/usr/bin/env python3
"""
Build the agentsh-tensorlake custom sandbox image.

Usage:
    export TENSORLAKE_API_KEY="your-key"
    python build_image.py

The build runs through the tensorlake SDK's `Image.build()`, which materializes
the Dockerfile in a rootfs-builder sandbox, snapshots it, and registers the
result as a named sandbox template. `verbose=True` streams the builder's
progress (provision -> RUN steps -> snapshot -> register) so a slow snapshot is
not mistaken for a hang.

Two things matter on Tensorlake's current platform:
  * A `.dockerignore` (committed next to this file) keeps the build context
    small. Without it the SDK uploads the whole repo - including the 100MB+
    .venv - to the builder, which has failed with "Command 'mkdir' failed with
    exit code -1".
  * Builder-sandbox creation occasionally returns a transient HTTP 422
    ("reason: not_found"). It hits both this path and the `tl sbx image create`
    CLI; if you see it, just re-run. `tl sbx image create <Dockerfile>` is an
    equivalent fallback.

Re-running re-registers the same name; Tensorlake names are unique within a
project, so a second run may fail with a conflict. To force a clean rebuild,
change IMAGE_NAME in this file.
"""

import os
import sys

from tensorlake import Image

IMAGE_NAME = "agentsh-sandbox-v0_20_3-i1"
AGENTSH_VERSION = "0.20.3"
DEB_URL = (
    f"https://github.com/canyonroad/agentsh/releases/download/"
    f"v{AGENTSH_VERSION}/agentsh_{AGENTSH_VERSION}_linux_amd64.deb"
)


def make_image() -> "Image":
    """Construct (but do not build) the agentsh sandbox Image."""
    return (
        Image(name=IMAGE_NAME, base_image="tensorlake/ubuntu-systemd")
        # NOTE: the tensorlake/ubuntu-systemd base runs build steps (and, at
        # runtime, sb.run commands) as the non-root user `tl-user` (uid 1000)
        # with passwordless sudo - unlike the old `ubuntu-systemd` base, which
        # ran as root. Every privileged step below is therefore wrapped in
        # sudo, file copies land in /tmp first (tl-user-writable) and are
        # sudo-installed into /etc, and the agent workspace is /workspace
        # (chowned to tl-user) rather than /root/workspace.
        #
        # Base packages
        .run(
            "sudo apt-get update && "
            "sudo apt-get install -y --no-install-recommends "
            "ca-certificates curl bash git libseccomp2 fuse3 python3 python3-pip "
            "&& sudo rm -rf /var/lib/apt/lists/*"
        )
        # agentsh debian package (download as tl-user, install with sudo)
        .run(
            f'curl -fsSL -L "{DEB_URL}" -o /tmp/agentsh.deb '
            "&& sudo dpkg -i /tmp/agentsh.deb "
            "&& rm -f /tmp/agentsh.deb "
            "&& agentsh --version"
        )
        # agentsh runtime directories. /etc + /var trees stay root-owned;
        # /workspace is handed to tl-user so runtime commands can read/write it.
        .run(
            "sudo mkdir -p /etc/agentsh/policies "
            "/var/lib/agentsh/quarantine "
            "/var/lib/agentsh/sessions "
            "/var/lib/agentsh/trash "
            "/var/log/agentsh "
            "&& sudo chmod 755 /etc/agentsh /etc/agentsh/policies "
            "/var/lib/agentsh /var/lib/agentsh/quarantine "
            "/var/lib/agentsh/sessions /var/lib/agentsh/trash /var/log/agentsh "
            "&& sudo mkdir -p /workspace "
            "&& sudo chown tl-user:tl-user /workspace"
        )
        # Policy + config files. write_file (what .copy uses) runs as tl-user
        # and cannot write to /etc, so stage in /tmp then sudo-install.
        .copy("default.yaml", "/tmp/default.yaml")
        .copy("config.yaml", "/tmp/config.yaml")
        .run(
            "sudo cp /tmp/default.yaml /etc/agentsh/policies/default.yaml "
            "&& sudo cp /tmp/config.yaml /etc/agentsh/config.yaml "
            "&& rm -f /tmp/default.yaml /tmp/config.yaml"
        )
        # Allow non-root FUSE mounts (for parity with reference repos)
        .run('echo "user_allow_other" | sudo tee -a /etc/fuse.conf > /dev/null')
        # v0.20.3 hybrid: shim_install=auto installs the session's Landlock +
        # seccomp filters on the shim's own process before exec'ing the user's
        # command (closes the sandbox-SDK sibling-process-tree gap, #267/#283),
        # while ptrace-pid attached to indexify-supervisor covers what the shim
        # cannot - signal blocking (kill -9 1) and network DNS/proxy denials
        # (curl evil.com). Shim-only mode (no ptrace) misses both. v0.20.3's
        # #369 work (default_permissions + attr/entry FUSE caching) makes the
        # FUSE+ptrace combination stable on Tensorlake's 6.12.x kernel.
        .run("printf 'shim_install=auto\\n' | sudo tee /etc/agentsh/shim.conf > /dev/null")
        # Install a systemd unit so agentsh server auto-starts on microVM
        # boot. The service runs as root (systemd default), so it has the
        # CAP_SYS_PTRACE needed to seize indexify-supervisor. ExecStartPre
        # captures the indexify-supervisor PID for ptrace-pid attach;
        # sb.run commands are descendants of it (supervisor -> daemon -> cmd).
        .run(
            "printf '%s\\n' "
            "'[Unit]' "
            "'Description=agentsh runtime security server' "
            "'After=network.target' "
            "'' "
            "'[Service]' "
            "'Type=simple' "
            "'ExecStartPre=/bin/sh -c \"pgrep -f /opt/tensorlake/runtime/indexify-supervisor | head -1 > /run/agentsh-target.pid\"' "
            "'ExecStart=/usr/bin/agentsh server --config /etc/agentsh/config.yaml' "
            "'Restart=on-failure' "
            "'RestartSec=2' "
            "'StandardOutput=journal' "
            "'StandardError=journal' "
            "'' "
            "'[Install]' "
            "'WantedBy=multi-user.target' "
            "| sudo tee /etc/systemd/system/agentsh.service > /dev/null "
            "&& sudo mkdir -p /etc/systemd/system/multi-user.target.wants "
            "&& sudo ln -sf /etc/systemd/system/agentsh.service "
            "/etc/systemd/system/multi-user.target.wants/agentsh.service "
            "&& cat /etc/systemd/system/agentsh.service"
        )
        # Persist AGENTSH_SERVER/AGENTSH_SHIM_FORCE into /etc/environment via
        # sudo (the SDK's .env() does an unprivileged `>> /etc/environment`
        # redirect that tl-user cannot perform). Tensorlake's exec API does not
        # source /etc/environment anyway, so callers still pass AGENTSH_ENV per
        # sb.run(); this is mainly for PAM logins (ssh) into the sandbox.
        .run(
            "printf '%s\\n' "
            "'AGENTSH_SERVER=\"http://127.0.0.1:18080\"' "
            "'AGENTSH_SHIM_FORCE=\"1\"' "
            "| sudo tee -a /etc/environment > /dev/null"
        )
        .workdir("/workspace")
        # Install the shell shim - MUST BE THE LAST builder step (runs as root
        # via sudo to modify /bin/bash). Anything after this would route through
        # agentsh during the build and hit the runtime policy.
        .run(
            "sudo agentsh shim install-shell "
            "--root / "
            "--shim /usr/bin/agentsh-shell-shim "
            "--bash "
            "--i-understand-this-modifies-the-host"
        )
    )


def build() -> None:
    if not os.environ.get("TENSORLAKE_API_KEY"):
        print("Error: TENSORLAKE_API_KEY not set", file=sys.stderr)
        sys.exit(1)

    image = make_image()

    print(f"Building image '{IMAGE_NAME}' with agentsh v{AGENTSH_VERSION}...")
    print(
        "Note: this may take 2-5 minutes on first run "
        "(downloads agentsh deb, installs packages, snapshots VM)."
    )
    response = image.build(
        registered_name=IMAGE_NAME,
        cpus=2.0,
        memory_mb=2048,
        disk_mb=10240,
        # Stream the builder's progress (provision -> RUN steps -> snapshot ->
        # register). Without this the build is silent for minutes, which makes
        # a slow snapshot indistinguishable from a hang.
        verbose=True,
    )
    image_id = response.get("id") if isinstance(response, dict) else None
    suffix = f" (id={image_id})" if image_id else ""
    print(f"OK: image '{IMAGE_NAME}' registered{suffix}.")


if __name__ == "__main__":
    build()
