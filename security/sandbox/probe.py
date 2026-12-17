"""Offline sandbox capability probe."""

import json
import os
import socket
from pathlib import Path


def main():
    status = Path("/proc/self/status").read_text()

    capabilities = {}

    for line in status.splitlines():
        if line.startswith(("CapEff:", "CapPrm:")):
            key, value = line.split(":", 1)
            capabilities[key] = int(value.strip(), 16)

    interfaces = sorted(
        name for _, name in socket.if_nameindex()
    )

    mounts = Path("/proc/self/mountinfo").read_text()

    usr_mounts = [
        line.split()
        for line in mounts.splitlines()
        if line.split()[4] == "/usr"
    ]

    result = {
        "network_isolated": interfaces == ["lo"],
        "home_empty": not any(Path("/home").iterdir()),
        "capabilities_dropped": (
            set(capabilities) == {"CapEff", "CapPrm"}
            and all(v == 0 for v in capabilities.values())
        ),
        "system_read_only": (
            bool(usr_mounts)
            and all(
                "ro" in entry[5].split(",")
                for entry in usr_mounts
            )
        ),
        "environment_clean": not any(
            name in os.environ
            for name in (
                "BOT_TOKEN",
                "TELEGRAM_BOT_TOKEN",
                "API_KEY",
                "DATABASE_URL",
            )
        ),
    }

    result["passed"] = all(result.values())

    print(json.dumps(result, indent=2))

    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
