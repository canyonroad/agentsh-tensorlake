#!/usr/bin/env python3
"""
Build the agentsh-tensorlake custom sandbox image.

Usage:
    export TENSORLAKE_API_KEY="your-key"
    python build_image.py

Re-running rebuilds the image and attempts to re-register the same name;
Tensorlake names must be unique within a project, so a second run may fail
with a conflict from the server. To force a clean rebuild, change IMAGE_NAME
in this file or delete the registered image via `tl sbx image rm <name>`.
"""

import os
import sys

from tensorlake import Image

IMAGE_NAME = "agentsh-sandbox-v0_19_0-i3"
AGENTSH_VERSION = "0.19.0"
DEB_URL = (
    f"https://github.com/canyonroad/agentsh/releases/download/"
    f"v{AGENTSH_VERSION}/agentsh_{AGENTSH_VERSION}_linux_amd64.deb"
)


def build() -> None:
    if not os.environ.get("TENSORLAKE_API_KEY"):
        print("Error: TENSORLAKE_API_KEY not set", file=sys.stderr)
        sys.exit(1)

    image = (
        Image(name=IMAGE_NAME, base_image="ubuntu-systemd")
        # Base packages
        .run(
            "apt-get update && "
            "apt-get install -y --no-install-recommends "
            "ca-certificates curl bash git libseccomp2 fuse3 python3 python3-pip "
            "&& rm -rf /var/lib/apt/lists/*"
        )
        # agentsh debian package
        .run(
            f'curl -fsSL -L "{DEB_URL}" -o /tmp/agentsh.deb '
            "&& dpkg -i /tmp/agentsh.deb "
            "&& rm -f /tmp/agentsh.deb "
            "&& agentsh --version"
        )
        # agentsh runtime directories
        .run(
            "mkdir -p /etc/agentsh/policies "
            "/var/lib/agentsh/quarantine "
            "/var/lib/agentsh/sessions "
            "/var/log/agentsh "
            "/root/workspace "
            "&& chmod 755 /etc/agentsh /etc/agentsh/policies "
            "/var/lib/agentsh /var/lib/agentsh/quarantine "
            "/var/lib/agentsh/sessions /var/log/agentsh /root/workspace"
        )
        # Policy + config files
        .copy("default.yaml", "/etc/agentsh/policies/default.yaml")
        .copy("config.yaml", "/etc/agentsh/config.yaml")
        # Allow non-root FUSE mounts (for parity with reference repos)
        .run('echo "user_allow_other" >> /etc/fuse.conf')
        # Install a systemd unit so agentsh server auto-starts on microVM boot.
        # The agentsh debian package does NOT ship one. The unit also writes
        # the indexify-supervisor PID to /run/agentsh-target.pid via an
        # ExecStartPre helper - agentsh's ptrace tracer reads that PID and
        # attaches to it, then auto-traces every descendant via
        # PTRACE_O_TRACEFORK. That is what makes file_rules apply to
        # commands spawned by Tensorlake's exec API outside the agentsh
        # process tree (see DETECT.md).
        # Note: heredocs don't survive Tensorlake's `.run()` command transport,
        # so we use printf with explicit newline escapes.
        .run(
            "printf '%s\\n' "
            "'[Unit]' "
            "'Description=agentsh runtime security server' "
            "'After=network.target' "
            "'' "
            "'[Service]' "
            "'Type=simple' "
            # ExecStartPre captures the workload-supervisor PID into a file
            # that agentsh's ptrace tracer then reads (target_pid_file in
            # config.yaml). pgrep returns multiple PIDs (parent + children);
            # head -1 keeps the oldest, which is the supervisor itself.
            "'ExecStartPre=/bin/sh -c \"pgrep -f /opt/tensorlake/runtime/indexify-supervisor | head -1 > /run/agentsh-target.pid\"' "
            "'ExecStart=/usr/bin/agentsh server --config /etc/agentsh/config.yaml' "
            "'Restart=on-failure' "
            "'RestartSec=2' "
            "'StandardOutput=journal' "
            "'StandardError=journal' "
            "'' "
            "'[Install]' "
            "'WantedBy=multi-user.target' "
            "> /etc/systemd/system/agentsh.service "
            "&& mkdir -p /etc/systemd/system/multi-user.target.wants "
            "&& ln -sf /etc/systemd/system/agentsh.service "
            "/etc/systemd/system/multi-user.target.wants/agentsh.service "
            "&& cat /etc/systemd/system/agentsh.service"
        )
        # Set environment + workdir BEFORE the shim install. Tensorlake's
        # `.env()` is implemented as `sh -c 'printf ... >> /etc/environment'`,
        # so it MUST run before the shim takes over - otherwise the redirect
        # to /etc gets blocked by agentsh's own runtime policy on the build VM.
        .env("AGENTSH_SERVER", "http://127.0.0.1:18080")
        # Force shim to route through agentsh regardless of TTY state.
        # Tensorlake's exec API may not allocate a TTY for short commands.
        .env("AGENTSH_SHIM_FORCE", "1")
        .workdir("/root/workspace")
        # Install the shell shim - MUST BE THE LAST builder step.
        # Anything after this would route through agentsh during the build
        # and hit the runtime policy (which denies writes to /etc, etc.).
        .run(
            "agentsh shim install-shell "
            "--root / "
            "--shim /usr/bin/agentsh-shell-shim "
            "--bash "
            "--i-understand-this-modifies-the-host"
        )
    )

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
    )
    image_id = response.get("id") if isinstance(response, dict) else None
    suffix = f" (id={image_id})" if image_id else ""
    print(f"OK: image '{IMAGE_NAME}' registered{suffix}.")


if __name__ == "__main__":
    build()
