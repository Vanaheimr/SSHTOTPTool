#!/usr/bin/env bash
#
# OpenSSH against OpenSSH, both unmodified, with hermod-ssh-totp on either end:
# sshd checks the token through pam_exec, ssh sends it through SSH_ASKPASS.
#
#   sudo e2e/openssh-pam-exec.sh /path/to/hermod-ssh-totp
#
# It rewrites /etc/pam.d/sshd for as long as it runs and puts it back afterwards,
# adds two users and installs OpenSSH if it is missing - so it is meant for a
# throwaway machine: a container (the CI's debian:13 leg) or a VM. It refuses to
# run anywhere else unless HERMOD_SSH_TOTP_E2E_ON_THIS_MACHINE=1 says so.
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

if ! command -v sshd >/dev/null 2>&1 && [ ! -x /usr/sbin/sshd ]; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server openssh-client >/dev/null
fi

sshd_bin="$(command -v sshd || echo /usr/sbin/sshd)"
examples="$(cd "$(dirname "$0")/../examples" && pwd)"
work="$(mktemp -d)"
tool=/usr/local/bin/hermod-ssh-totp
log="$work/hermod-ssh-totp.log"
sshd_pid=""
failures=0

cleanup() {
    [ -n "$sshd_pid" ] && kill "$sshd_pid" 2>/dev/null || true
    [ -f "$work/pam.d-sshd.orig" ] && cp -p "$work/pam.d-sshd.orig" /etc/pam.d/sshd
    rm -rf "$work"
}
trap cleanup EXIT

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
for user in alice bob; do
    home="$(getent passwd "$user" | cut -d: -f6)"
    install -d -m 0700 -o "$user" -g "$user" "$home/.config" "$home/.config/hermod-ssh-totp" "$home/.config/hermod-ssh-totp/127.0.0.1"
    install -m 0600 -o "$user" -g "$user" "/etc/hermod-ssh-totp/$user.json" "$home/.config/hermod-ssh-totp/127.0.0.1/$user.json"
done

# --- sshd: publickey, then keyboard-interactive through PAM ---------------------------------------

# The README's files, as they are: what is documented is what is tested. Only the log moves into
# the workspace, so that this run reads its own.
cp -p /etc/pam.d/sshd "$work/pam.d-sshd.orig"
sed "s#log=/var/log/hermod-ssh-totp.log#log=$log#" "$examples/pam.d-sshd" > /etc/pam.d/sshd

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

install -m 0600 -o bob -g bob /etc/hermod-ssh-totp/alice.json /tmp/bob-has-alices.json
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
