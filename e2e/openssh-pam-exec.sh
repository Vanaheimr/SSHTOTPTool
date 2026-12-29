#!/usr/bin/env bash
#
# OpenSSH against OpenSSH, both unmodified, with hermod-ssh-totp on either end:
# sshd checks the token through pam_exec, ssh sends it through SSH_ASKPASS.
#
#   sudo e2e/openssh-pam-exec.sh /path/to/hermod-ssh-totp
#
# It rewrites /etc/pam.d/sshd for as long as it runs and puts it back afterwards
# (or removes it, where there was none), adds two users and installs OpenSSH if it is missing - so it is meant for a
# throwaway machine: a container (the CI's distribution matrix) or a VM. It
# refuses to run anywhere else unless HERMOD_SSH_TOTP_E2E_ON_THIS_MACHINE=1 says so.
#
# It runs on the distributions the CI checks - Debian and Ubuntu (apt), Fedora and
# the RHEL family (dnf), Alpine (apk) - and does on each what the README says to do
# there: on Debian and Ubuntu examples/pam.d-sshd as it is; elsewhere the auth
# lines of that file in place of the distribution's own, and the rest of the
# distribution's file kept. That file is /etc/pam.d/sshd, or /usr/lib/pam.d/sshd
# (Alpine since 3.25), which PAM reads only while there is none in /etc/pam.d.
#
# What it shows:
#   1. publickey + the token of alice's configuration lets alice in;
#   2. the token of another secret does not;
#   3. the key alone does not (the token is a second factor, not an option);
#   4. bob's token is not alice's (one file per user, found by PAM_USER).

set -euo pipefail

tool_source="${1:?usage: $0 /path/to/hermod-ssh-totp}"
port="${HERMOD_SSH_TOTP_E2E_PORT:-2222}"

if [ "$(id -u)" != 0 ]; then
    echo "Run this as root: it rewrites /etc/pam.d/sshd and adds users." >&2
    exit 2
fi

if [ ! -f /.dockerenv ] && [ ! -f /run/.containerenv ] && [ "${HERMOD_SSH_TOTP_E2E_ON_THIS_MACHINE:-}" != 1 ]; then
    echo "This is not a container: set HERMOD_SSH_TOTP_E2E_ON_THIS_MACHINE=1 if this machine may have its PAM configuration rewritten for a minute." >&2
    exit 2
fi

# --- OpenSSH, and what the steps below use ---------------------------------------------------------

# Alpine's plain sshd is built without PAM; openssh-server-pam brings sshd.pam beside it.
find_sshd() {
    if   [ -x /usr/sbin/sshd.pam ]; then echo /usr/sbin/sshd.pam
    elif [ -f /etc/alpine-release ]; then return 1
    elif command -v sshd >/dev/null 2>&1; then command -v sshd
    elif [ -x /usr/sbin/sshd ]; then echo /usr/sbin/sshd
    else return 1
    fi
}

if ! find_sshd >/dev/null || ! command -v ssh >/dev/null 2>&1 || ! command -v useradd >/dev/null 2>&1 || ! command -v su >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server openssh-client >/dev/null
    elif command -v dnf >/dev/null 2>&1; then
        dnf -q -y install openssh-server openssh-clients shadow-utils util-linux >/dev/null
    elif command -v apk >/dev/null 2>&1; then
        # libssl3: .NET's cryptography loads libssl and libcrypto, and openssh needs only the latter.
        apk add -q openssh-server-pam openssh-client openssh-keygen linux-pam shadow libssl3 >/dev/null
    else
        echo "No apt-get, dnf or apk here: install openssh-server and openssh-client by hand." >&2
        exit 2
    fi
fi

sshd_bin="$(find_sshd)"
examples="$(cd "$(dirname "$0")/../examples" && pwd)"
work="$(mktemp -d)"
tool=/usr/local/bin/hermod-ssh-totp
log="$work/hermod-ssh-totp.log"
sshd_pid=""
pam_file=""
failures=0

cleanup() {
    [ -n "$sshd_pid" ] && kill "$sshd_pid" 2>/dev/null || true
    case "$pam_file" in
        "")              ;;                                                   # not touched yet
        /etc/pam.d/sshd) cp -p "$work/pam.d-sshd.orig" /etc/pam.d/sshd ;;
        *)               rm -f /etc/pam.d/sshd ;;                             # the distribution's own is elsewhere
    esac
    rm -rf "$work"
}
trap cleanup EXIT

[ -f /etc/os-release ] && (. /etc/os-release && echo "$PRETTY_NAME")
install -d /usr/local/bin
install -m 0755 "$tool_source" "$tool"
"$tool" version

# --- the users, their keys and their configurations ---------------------------------------------

for user in alice bob; do
    id "$user" >/dev/null 2>&1 || useradd -m -s /bin/sh "$user"
    su "$user" -c 'mkdir -p ~/.ssh && chmod 700 ~/.ssh && rm -f ~/.ssh/id_ed25519* && ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519 && cp ~/.ssh/id_ed25519.pub ~/.ssh/authorized_keys'
done

install -d -m 0700 /etc/hermod-ssh-totp
rm -f /etc/hermod-ssh-totp/*.json
"$tool" new --config /etc/hermod-ssh-totp/alice.json --validity 30 --length 12
"$tool" new --config /etc/hermod-ssh-totp/bob.json   --validity 30 --length 12 --alphabet 0123456789 --hash SHA512

# Each client keeps its copy by host and user, as askpass finds it: ~/.config/hermod-ssh-totp/%h/%u.json.
# By the user's own group, whatever it is called: not every useradd makes one of the user's name.
for user in alice bob; do
    home="$(getent passwd "$user" | cut -d: -f6)"
    group="$(id -gn "$user")"
    install -d -m 0700 -o "$user" -g "$group" "$home/.config" "$home/.config/hermod-ssh-totp" "$home/.config/hermod-ssh-totp/127.0.0.1"
    install -m 0600 -o "$user" -g "$group" "/etc/hermod-ssh-totp/$user.json" "$home/.config/hermod-ssh-totp/127.0.0.1/$user.json"
done

# --- sshd: publickey, then keyboard-interactive through PAM ---------------------------------------

# The README's files, as they are: what is documented is what is tested. Only the log moves into
# the workspace, so that this run reads its own.
for file in /etc/pam.d/sshd /usr/lib/pam.d/sshd; do
    if [ -f "$file" ]; then
        cp -p "$file" "$work/pam.d-sshd.orig"
        pam_file="$file"
        break
    fi
done
if [ -z "$pam_file" ]; then
    echo "There is no PAM file for sshd, neither in /etc/pam.d nor in /usr/lib/pam.d." >&2
    exit 1
fi
echo "The distribution's PAM file: $pam_file"
install -d -m 0755 /etc/pam.d
if [ -f /etc/debian_version ]; then
    sed "s#log=/var/log/hermod-ssh-totp.log#log=$log#" "$examples/pam.d-sshd" > /etc/pam.d/sshd
else
    # Elsewhere, as the README says for every other distribution: the auth lines of the example in
    # place of the distribution's own ("auth substack password-auth", "auth include base-auth", ...),
    # and its account, password and session lines as they are.
    {
        sed -n "s#log=/var/log/hermod-ssh-totp.log#log=$log#; /^auth[[:space:]]/p" "$examples/pam.d-sshd"
        grep -vE '^[[:space:]]*-?auth[[:space:]]' "$work/pam.d-sshd.orig"
    } > /etc/pam.d/sshd
fi
echo "--- /etc/pam.d/sshd ---"
grep -vE '^[[:space:]]*(#|$)' /etc/pam.d/sshd

ssh-keygen -q -t ed25519 -N "" -f "$work/host_ed25519"
cat > "$work/sshd_config" <<EOF
Include $examples/sshd_config.d-hermod-ssh-totp.conf
Port $port
ListenAddress 127.0.0.1
HostKey $work/host_ed25519
PidFile $work/sshd.pid
PrintMotd no
LogLevel VERBOSE
EOF

mkdir -p /run/sshd

# The failures below are deliberate: OpenSSH 9.8+ would otherwise punish 127.0.0.1 for them and drop
# the next login. An older sshd has no penalties - and does not start with a keyword it does not know
# ("Bad configuration option: PerSourcePenalties"), so the line goes in only where sshd -t takes it.
cp "$work/sshd_config" "$work/sshd_config.base"
echo "PerSourcePenalties no" >> "$work/sshd_config"
if ! "$sshd_bin" -t -f "$work/sshd_config" 2>/dev/null; then
    cp "$work/sshd_config.base" "$work/sshd_config"
fi
"$sshd_bin" -t -f "$work/sshd_config"

ssh -V
"$sshd_bin" -D -e -f "$work/sshd_config" 2> "$work/sshd.log" &
sshd_pid=$!

for _ in $(seq 1 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
    sleep 0.1
done

# --- ssh: the token from SSH_ASKPASS ------------------------------------------------------------

# $1 user, $2 the configuration path as askpass gets it, $3.. further ssh options
login() {
    local user="$1" config="$2"
    shift 2
    su "$user" -c "SSH_ASKPASS=$tool SSH_ASKPASS_REQUIRE=force HERMOD_SSH_TOTP_CONFIG='$config' \
                   ssh -p $port -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
                       -o BatchMode=no $* $user@127.0.0.1 echo TOTP-LOGIN-OK" </dev/null 2>&1 || true
}

expect() {
    local what="$1" wanted="$2" output="$3"
    if { [ "$wanted" = in ] && grep -q TOTP-LOGIN-OK <<<"$output"; } ||
       { [ "$wanted" = out ] && ! grep -q TOTP-LOGIN-OK <<<"$output"; }; then
        echo "ok   - $what"
    else
        echo "FAIL - $what"
        echo "$output" | sed 's/^/       /'
        failures=$((failures + 1))
    fi
}

expect "publickey + alice's token lets alice in" in \
       "$(login alice '~/.config/hermod-ssh-totp/%h/%u.json')"

# The README's wrapper, which needs no variable set: its default is the very path above.
install -m 0755 "$examples/ssh-totp" /usr/local/bin/ssh-totp
expect "examples/ssh-totp lets alice in" in \
       "$(su alice -c "SSH_ASKPASS_TOTP=$tool ssh-totp -p $port -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
                       -o LogLevel=ERROR alice@127.0.0.1 echo TOTP-LOGIN-OK" </dev/null 2>&1 || true)"

su alice -c "$tool new --config /tmp/alice-wrong.json" 2>/dev/null
expect "the token of another secret does not" out \
       "$(login alice /tmp/alice-wrong.json)"
rm -f /tmp/alice-wrong.json

expect "the key alone does not" out \
       "$(login alice '~/.config/hermod-ssh-totp/%h/%u.json' -o KbdInteractiveAuthentication=no)"

install -m 0600 -o bob -g "$(id -gn bob)" /etc/hermod-ssh-totp/alice.json /tmp/bob-has-alices.json
expect "alice's token is not bob's" out \
       "$(login bob /tmp/bob-has-alices.json)"
rm -f /tmp/bob-has-alices.json

expect "bob with his own token gets in" in \
       "$(login bob '~/.config/hermod-ssh-totp/%h/%u.json')"

echo "--- what pam_exec logged ---"
cat "$log" 2>/dev/null || true

if [ "$failures" != 0 ]; then
    echo "--- sshd ---"
    cat "$work/sshd.log"
    echo "$failures check(s) failed."
    exit 1
fi

echo "All checks passed."
