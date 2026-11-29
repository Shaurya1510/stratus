#!/usr/bin/env bash
# =============================================================================
# install.sh — prepare this machine to run Stratus
# =============================================================================
# Checks the operating system, verifies every command Stratus depends on,
# installs the missing ones, builds the Python environment and sets file
# permissions. The goal is that a person who has never seen this project can
# clone it and run one command.
#
#   ./stratus.sh install              install everything, asking before apt
#   ./stratus.sh install --yes        never ask (for scripted or CI use)
#   ./stratus.sh install --check      report what is missing, change nothing
# =============================================================================

# set -e   : stop at the first command that fails, instead of ploughing on
# set -u   : treat an undefined variable as an error, which catches typos
# set -o pipefail : a pipeline fails if ANY stage fails, not just the last one
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

# -----------------------------------------------------------------------------
# Required commands, written as "binary:package" pairs.
# The binary is what we test for; the package is what apt must install to get
# it. They differ often enough (ss lives in iproute2, lsblk in util-linux) that
# guessing would produce confusing failures.
# -----------------------------------------------------------------------------
REQUIRED=(
    "python3:python3"
    "tar:tar"
    "lsblk:util-linux"
    "findmnt:util-linux"
    "ip:iproute2"
    "ss:iproute2"
    "sqlite3:sqlite3"
    "awk:gawk"
    "sed:sed"
    "grep:grep"
    "zenity:zenity"
)

# Not required, but each one enables a feature. Their absence is a warning.
OPTIONAL=(
    "systemd-run:systemd:resource limits and application confinement"
    "systemctl:systemd:running applications as supervised services"
    "node:nodejs:hosting Node.js projects"
    "npm:npm:installing Node.js project dependencies"
    "ufw:ufw:opening firewall ports automatically"
    "rsync:rsync:faster incremental backups"
    "xdg-open:xdg-utils:opening hosted applications in a browser"
    "nmcli:network-manager:listing and joining Wi-Fi networks from Stratus"
    "javac:default-jdk:hosting Java projects"
)

# -----------------------------------------------------------------------------
# Package installation, written once so the required and optional paths cannot
# disagree about how this distribution installs software.
# -----------------------------------------------------------------------------
install_command() {
    if uses_apt;        then printf 'sudo apt-get install -y %s' "$*"
    elif have dnf;      then printf 'sudo dnf install -y %s' "$*"
    elif have pacman;   then printf 'sudo pacman -S --needed %s' "$*"
    elif have zypper;   then printf 'sudo zypper install -y %s' "$*"
    else                     printf 'install with your package manager: %s' "$*"
    fi
}

install_packages() {
    if uses_apt;      then sudo apt-get update && sudo apt-get install -y "$@"
    elif have dnf;    then sudo dnf install -y "$@"
    elif have pacman; then sudo pacman -S --needed --noconfirm "$@"
    elif have zypper; then sudo zypper install -y "$@"
    else warn "Unknown package manager."; return 1
    fi
}

ASSUME_YES=0
CHECK_ONLY=0

# -----------------------------------------------------------------------------
# Argument parsing. A while/case loop is used rather than getopts because
# getopts only understands single-letter flags, and long names read better in
# a command a student types by hand.
# `shift` discards the argument just handled and moves to the next.
# -----------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        -y|--yes)   ASSUME_YES=1; shift ;;
        -c|--check) CHECK_ONLY=1; shift ;;
        -h|--help)
            sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) die "Unknown option: $1 (try --help)" ;;
    esac
done

require_linux
require_not_root

section "Stratus installation"
info "Distribution : $(distro_name)"
info "Kernel       : $(uname -r)"
info "Architecture : $(uname -m)"
info "User         : $(id -un)"

# =============================================================================
# 1. Work out what is missing
# =============================================================================
section "Checking required commands"

missing_packages=()   # empty array; entries appended with +=
missing_count=0

for entry in "${REQUIRED[@]}"; do
    # "${entry%%:*}" strips the longest match of ":*" from the end, leaving the
    # binary. "${entry##*:}" strips everything up to the last colon, leaving the
    # package. This is parameter expansion — no external process is spawned.
    binary="${entry%%:*}"
    package="${entry##*:}"
    if have "$binary"; then
        ok "$(label "$binary") found"
    else
        fail "$(label "$binary") missing (package: $package)"
        missing_packages+=("$package")
        missing_count=$(( missing_count + 1 ))
    fi
done

# python3-venv provides no binary of its own, so it is tested by asking Python.
# Ubuntu ships the venv module without ensurepip (which puts pip into a new
# environment); without ensurepip no project's packages can be installed.
if python3 -c "import venv, ensurepip" >/dev/null 2>&1; then
    ok "$(label "python3-venv") found"
else
    fail "$(label "python3-venv") missing (package: python3-venv)"
    missing_packages+=("python3-venv")
    missing_count=$(( missing_count + 1 ))
fi

# Python must be at least 3.10 for the syntax the project uses (match
# statements and the `X | Y` type union form).
if have python3; then
    version="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
    major="${version%%.*}"
    minor="${version##*.}"
    if (( major > 3 || (major == 3 && minor >= 10) )); then
        ok "$(label "python version") $version"
    else
        fail "$(label "python version") $version — Stratus needs 3.10 or newer"
        missing_count=$(( missing_count + 1 ))
    fi
fi

section "Checking optional commands"
missing_optional=()
for entry in "${OPTIONAL[@]}"; do
    binary="${entry%%:*}"
    rest="${entry#*:}"                 # everything after the first colon
    package="${rest%%:*}"
    purpose="${rest#*:}"
    if have "$binary"; then
        ok "$(label "$binary") found"
    else
        warn "$(label "$binary") missing — needed for $purpose (package: $package)"
        # systemd is never installed this way: it is the init system, and a
        # machine without it needs a different fix than an apt command.
        [[ "$package" == "systemd" ]] || missing_optional+=("$package")
    fi
done

# Deduplicate, because two binaries can come from one package.
if (( ${#missing_optional[@]} )); then
    mapfile -t missing_optional < <(printf '%s\n' "${missing_optional[@]}" | sort -u)
fi

if (( CHECK_ONLY )); then
    section "Summary"
    if (( missing_count == 0 )); then
        ok "Everything required is present."
        exit 0
    fi
    fail "$missing_count required item(s) missing."
    exit 1
fi

# =============================================================================
# 2. Everything that needs root, in ONE password prompt
# =============================================================================
# Missing packages, the AppArmor switch that lets systemd lock projects in,
# and lingering are collected and done together by shell/system-setup.sh,
# through pkexec (a graphical prompt) or sudo. The answer is remembered, so a
# person is asked once, not on every start. Declining is fine: Stratus falls
# back to portable runtimes and RAM/CPU limits.
# =============================================================================
SETUP_MEMORY="$STRATUS_CONFIG_DIR/system-setup.asked"

# Optional packages worth installing for the person; ufw and NetworkManager
# change how the machine is networked, so they are only ever suggested.
root_packages=("${missing_packages[@]}")
for package in "${missing_optional[@]}"; do
    case "$package" in ufw|network-manager) ;; *) root_packages+=("$package") ;; esac
done
if (( ${#root_packages[@]} )); then
    mapfile -t root_packages < <(printf '%s\n' "${root_packages[@]}" | sort -u)
fi
setup_args=()
asked=()
(( ${#root_packages[@]} )) && { setup_args+=(--packages "${root_packages[*]}"); asked+=("packages: ${root_packages[*]}"); }
if [[ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == "1" ]]; then
    setup_args+=(--userns); asked+=("allow user namespaces, so member projects cannot see your files")
fi
if have loginctl && [[ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" == "no" ]]; then
    setup_args+=(--linger); asked+=("keep the server running after you log out (linger)")
fi

run_system_setup() {
    local script="$STRATUS_SHELL_DIR/system-setup.sh"
    if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] && have pkexec; then
        pkexec /bin/bash "$script" --user "$(id -un)" "$@" && return 0
        [[ -t 0 ]] || return 1          # cancelled, or no graphical agent
    fi
    if [[ -t 0 ]] && have sudo; then
        sudo /bin/bash "$script" --user "$(id -un)" "$@"; return
    fi
    return 1
}

if (( ${#setup_args[@]} == 0 )); then
    ok "Nothing on this machine needs administrator rights"
elif [[ "${STRATUS_SYSTEM_SETUP:-}" == "skip" ]]; then
    note "Skipping the administrator step (STRATUS_SYSTEM_SETUP=skip)"
elif [[ -f "$SETUP_MEMORY" ]] && (( ${#missing_packages[@]} == 0 )); then
    note "Administrator step already offered once; Stratus uses its fallbacks for the rest."
    note "To be asked again: rm $SETUP_MEMORY && ./stratus.sh install"
else
    section "One-time system setup (asks for your password once)"
    for item in "${asked[@]}"; do note "  • $item"; done
    mkdir -p "$STRATUS_CONFIG_DIR"; chmod 700 "$STRATUS_CONFIG_DIR"
    if run_system_setup "${setup_args[@]}"; then
        ok "System setup done"
        printf 'accepted %s\n' "$(date -Is)" > "$SETUP_MEMORY"
    else
        warn "System setup was skipped or declined; Stratus will use its fallbacks"
        printf 'declined %s\n' "$(date -Is)" > "$SETUP_MEMORY"
    fi
    hash -r
fi

# Only the truly required commands stop the installation.
for entry in "${REQUIRED[@]}"; do
    binary="${entry%%:*}"; package="${entry##*:}"
    [[ "$binary" == "zenity" ]] && continue      # only the file chooser needs it; typing a path still works
    have "$binary" || die "'$binary' is required. Install it with: $(install_command "$package")"
done

section "Python environment"

# An environment can exist and still be unusable. Debian and Kali package
# `ensurepip` separately from `venv`, so `python3 -m venv` can succeed and
# produce an environment with no pip inside it at all. Checking for the
# directory is therefore not enough — pip itself has to answer.
venv_has_pip() {
    [[ -x "$STRATUS_PYTHON" ]] && "$STRATUS_PYTHON" -m pip --version >/dev/null 2>&1
}

if venv_has_pip; then
    ok "Environment already exists at .runtime/venv"
else
    if [[ -x "$STRATUS_PYTHON" ]]; then
        warn "The existing environment has no working pip — rebuilding it"
    else
        info "Creating virtual environment…"
    fi

    # --clear empties an existing environment rather than failing on it.
    python3 -m venv --clear "$STRATUS_VENV" 2>/dev/null \
        || python3 -m venv "$STRATUS_VENV" \
        || die "Could not create the virtual environment. Install python3-venv: $(install_command python3-venv)"

    # Some distributions create the environment without pip. ensurepip puts it
    # there without touching the system Python.
    if ! venv_has_pip; then
        info "Bootstrapping pip inside the environment…"
        "$STRATUS_PYTHON" -m ensurepip --upgrade >/dev/null 2>&1 || true
    fi

    if ! venv_has_pip; then
        say ""
        fail "This Python cannot create an environment with pip in it."
        note "That means the standard library's ensurepip module is not installed."
        note "Install it, then run this again:"
        say ""
        say "    $(install_command python3-venv python3-pip)"
        say ""
        note "On Debian and Kali the package is sometimes version-specific, e.g."
        note "python3.13-venv. Check with: apt search '^python3.*-venv$'"
        die "pip is unavailable inside the virtual environment"
    fi
    ok "Created $STRATUS_VENV"
fi

info "Installing Python dependencies…"
# Called as `python -m pip` rather than through the pip script, because that
# script hard-codes an interpreter path and breaks if the environment moves.
"$STRATUS_PYTHON" -m pip install --quiet --disable-pip-version-check --upgrade pip >/dev/null 2>&1 || true
"$STRATUS_PYTHON" -m pip install --quiet --disable-pip-version-check -r "$STRATUS_ROOT/requirements.txt" \
    || die "Dependency installation failed. Check your network connection."
ok "Dependencies installed"

# Confirm the two libraries that everything else depends on actually import.
"$STRATUS_PYTHON" -c "import cryptography, textual" 2>/dev/null \
    && ok "cryptography and textual import correctly" \
    || die "Dependencies installed but cannot be imported."

# Node.js and a JDK: from apt above, or else a portable build downloaded once
# into ~/.local/share/stratus/runtimes/portable, so no project fails for lack of one.
section "Language runtimes"
need_runtimes=()
"$STRATUS_PYTHON" -c 'import sys; from core.system import runtimes; sys.exit(0 if runtimes.present("node") else 1)' 2>/dev/null || need_runtimes+=(node)
"$STRATUS_PYTHON" -c 'import sys; from core.system import runtimes; sys.exit(0 if runtimes.present("java") else 1)' 2>/dev/null || need_runtimes+=(java)
if (( ${#need_runtimes[@]} )); then
    (cd "$STRATUS_ROOT" && "$STRATUS_PYTHON" -m core.system.runtimes ensure "${need_runtimes[@]}") \
        && ok "Portable runtimes ready: ${need_runtimes[*]}" \
        || warn "Could not download ${need_runtimes[*]} now; Stratus tries again when a project needs it"
else
    ok "Node.js and Java are available"
fi

# =============================================================================
# 4. Permissions and directories
# =============================================================================
section "Permissions and directories"

# find ... -exec chmod: make every shell script executable. Without this the
# scripts can only be run as `bash script.sh`, which is a common and confusing
# stumbling block after copying a project between machines.
find "$STRATUS_ROOT/shell" -name '*.sh' -type f -exec chmod +x {} +
chmod +x "$STRATUS_ROOT/stratus.sh"
ok "Shell scripts marked executable"

# 700 = owner may read, write and enter; nobody else may look inside.
# The device identity and its private key live here.
mkdir -p "$STRATUS_CONFIG_DIR" "$STRATUS_RUNTIME_DIR"
chmod 700 "$STRATUS_CONFIG_DIR" "$STRATUS_RUNTIME_DIR"
ok "Created $STRATUS_CONFIG_DIR and $STRATUS_RUNTIME_DIR (private to you)"

# =============================================================================
# 5. Confinement capability
# =============================================================================
section "Application confinement"

if have systemd-run && [[ -n "${XDG_RUNTIME_DIR:-}" ]] && systemctl --user is-system-running >/dev/null 2>&1; then
    ok "systemd user services available — guest applications will be confined"
else
    warn "systemd user services unavailable on this session"
    note "Guest applications would run with your own file access."
    note "This is normal over plain SSH. On a desktop login it should work."
    note "To enable it for a headless user: sudo loginctl enable-linger $(id -un)"
fi

# =============================================================================
# 6. A launcher: the Stratus icon in the app menu and on the Desktop
# =============================================================================
section "Launcher"
make_launcher() {
    local target="$1"
    mkdir -p "$(dirname "$target")"
    cat > "$target" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Stratus
Comment=Private cloud for your local network
Exec="$STRATUS_ROOT/stratus.sh"
Path=$STRATUS_ROOT
Icon=$STRATUS_ROOT/shell/assets/stratus.svg
Terminal=true
Categories=Network;Utility;
DESKTOP
    chmod +x "$target"
}
if [[ "${STRATUS_NO_LAUNCHER:-}" != "1" ]]; then
    make_launcher "$HOME/.local/share/applications/stratus.desktop"
    desktop_dir="$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")"
    if [[ -d "$desktop_dir" ]]; then
        make_launcher "$desktop_dir/stratus.desktop"
        # GNOME only launches a Desktop icon it has been told to trust.
        have gio && gio set "$desktop_dir/stratus.desktop" metadata::trusted true 2>/dev/null || true
    fi
    have update-desktop-database && update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
    ok "Stratus is in the app menu and on the Desktop"
fi

# Remembered so ./stratus.sh only installs again when requirements change.
date -Is > "$STRATUS_ROOT/.runtime/installed"

section "Installation complete"
ok "Stratus is ready."
say ""
say "  Next steps:"
say "    ./stratus.sh doctor     check everything is healthy"
say "    ./stratus.sh            host a server or join one"
say ""
