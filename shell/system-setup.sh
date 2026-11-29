#!/usr/bin/env bash
# =============================================================================
# system-setup.sh — the few things Stratus needs root for, done in one go
# =============================================================================
# install.sh runs this ONCE, through pkexec (a graphical password prompt) or
# sudo, so the person types their password a single time. Every task is
# optional: if this is declined or fails, Stratus still runs with a fallback
# (portable Node/JDK, RAM/CPU limits instead of the full box).
#
#   system-setup.sh --user NAME [--packages "a b c"] [--userns] [--linger]
#
#   --packages  apt packages to install (zenity, python3-venv, nodejs, ...)
#   --userns    allow the user namespaces systemd needs to lock projects in
#               (Ubuntu 23.10+ blocks them through AppArmor), now and at boot
#   --linger    keep the user's services (the server) running after logout
# =============================================================================
set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 0
fi

TARGET_USER=""; PACKAGES=""; USERNS=0; LINGER=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --user)     TARGET_USER="$2"; shift 2 ;;
        --packages) PACKAGES="$2"; shift 2 ;;
        --userns)   USERNS=1; shift ;;
        --linger)   LINGER=1; shift ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || { echo "system-setup.sh must run as root" >&2; exit 1; }
status=0

if [[ -n "$PACKAGES" ]] && command -v apt-get >/dev/null 2>&1; then
    echo ":: Installing: $PACKAGES"
    # shellcheck disable=SC2086  # the list is meant to split into words
    if DEBIAN_FRONTEND=noninteractive apt-get update -qq \
       && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $PACKAGES; then
        echo "OK packages"
    else
        echo "FAILED packages"; status=1
    fi
fi

if (( USERNS )); then
    echo "kernel.apparmor_restrict_unprivileged_userns=0" > /etc/sysctl.d/60-stratus-userns.conf
    if sysctl -q -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null; then
        echo "OK userns"
    else
        echo "FAILED userns"; status=1
    fi
fi

if (( LINGER )) && [[ -n "$TARGET_USER" ]]; then
    if loginctl enable-linger "$TARGET_USER"; then echo "OK linger"; else echo "FAILED linger"; status=1; fi
fi

exit "$status"
