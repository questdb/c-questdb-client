#!/usr/bin/env bash
# Point apt at Hetzner's Ubuntu mirror. The hetzner-incus runner image ships
# with Canonical's archive, whose downloads sometimes stall; apt-get has no
# overall deadline, so a stalled download hangs the job until its timeout.
set -eu
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    sudo sed -i -E \
        -e 's#https?://([a-z0-9-]+\.)*archive\.ubuntu\.com/ubuntu/?#https://mirror.hetzner.com/ubuntu/packages#' \
        -e 's#https?://security\.ubuntu\.com/ubuntu/?#https://mirror.hetzner.com/ubuntu/security#' \
        "$f"
done
