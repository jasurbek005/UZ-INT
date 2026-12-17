#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"

PROBE="$ROOT/security/sandbox/probe.py"

test -f "$PROBE"

exec /usr/bin/timeout 15s /usr/bin/bwrap \
    --unshare-user \
    --unshare-pid \
    --unshare-net \
    --unshare-ipc \
    --unshare-uts \
    --die-with-parent \
    --new-session \
    --cap-drop ALL \
    --clearenv \
    --setenv PATH /usr/bin:/bin \
    --setenv HOME /tmp \
    --ro-bind /usr /usr \
    --symlink usr/bin /bin \
    --symlink usr/lib /lib \
    --symlink usr/lib64 /lib64 \
    --proc /proc \
    --dev /dev \
    --tmpfs /tmp \
    --tmpfs /home \
    --ro-bind "$PROBE" /probe.py \
    --chdir /tmp \
    /usr/bin/python3 -I /probe.py
