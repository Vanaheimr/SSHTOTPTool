# SSH TOTP Tool

[![CI](https://github.com/Vanaheimr/SSHTOTPTool/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/SSHTOTPTool/actions/workflows/ci.yml)

**Hermod's Time-Based one-Time Password for an unmodified OpenSSH**. `sshd` checks the token
through PAM (`pam_exec`), and `ssh` sends it through `SSH_ASKPASS`. Neither OpenSSH nor its source
is touched. The same token is what a [Hermod](https://github.com/Vanaheimr/Hermod) SSH server asks
for with `HermodTotpKeyboardInteractive`, and what a Hermod client answers with, so every pairing
works:

| client ↓ / server → | OpenSSH `sshd` + this tool | Hermod SSH server |
|---|---|---|
| **OpenSSH `ssh` + this tool** | ✅ | ✅ |
| **Hermod SSH client** | ✅ | ✅ (or the session-bound `totp@open.charging.cloud`) |

Each cell is a test: see [Testing](#testing).

```
 ssh ──(1) publickey──────────────────────────────▶ sshd                  partial success
     ◀─(2) keyboard-interactive "(alice@host) Password: " ── PAM ── pam_exec
     │                                                                    │
  SSH_ASKPASS                                                    expose_authtok (stdin)
     │                                                                    │
 hermod-ssh-totp askpass                               hermod-ssh-totp verify
   ~/.config/hermod-ssh-totp/%h/%u.json                  /etc/hermod-ssh-totp/%u.json
     │                                                                    │
     └──(3) the token ───────────────────────────────▶ exit 0 ⇒ signed in
```

---

## Contents

- [The token](#the-token)
- [The configuration file](#the-configuration-file)
- [Building and installing](#building-and-installing)
- [The server: sshd and PAM](#the-server-sshd-and-pam)
- [The client: ssh and SSH_ASKPASS](#the-client-ssh-and-ssh_askpass)
- [With Hermod on one end](#with-hermod-on-one-end)
- [Security](#security)
- [Troubleshooting](#troubleshooting)
- [Command reference](#command-reference)
- [Testing](#testing)

---

## The token

The token is that of Hermod's `TOTPGenerator`. TOTP.ts shares the format byte for byte, and the
canonical vectors of Hermod's test suite hold both to it. It is **not** RFC 6238: it is not a
6-digit code from an authenticator app, but a token of your own length and alphabet, for machines
rather than people.

```
slot  = floor(unixtime / validityTime)                 8 bytes, big-endian
hash  = HMAC-<hashAlgorithm>(key = sharedSecret as UTF-8, slot)
token = length characters of the alphabet, read off hash
```

A token is good in its own time slot and in the slots on either side of it, which gives two clocks
that disagree by up to one slot room to work. It is **not bound to the session**. An OpenSSH peer
knows nothing of the session's exporter material, so it could not compute a bound token. That is
the difference from the session-bound `totp@open.charging.cloud` that two Hermod ends speak; see
[Security](#security).

If you want a standard 6-digit RFC 6238 code for an authenticator app instead, you need neither
this tool nor Hermod: `libpam-google-authenticator` or `libpam-oath` do that.

## The configuration file

A configuration is Hermod's `TOTPConfig` as JSON, the same JSON Hermod's HTTP and SSH servers read.
**Both ends need the same file.**

```json
{
  "sharedSecret":  "10NN32wYqWA3ctdn75eZbr9u3ftsqGtN",
  "validityTime":  30,
  "length":        12,
  "alphabet":      "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
  "hashAlgorithm": "SHA256"
}
```

| Field | Default | Rules |
|---|---|---|
| `sharedSecret` | (required) | at least 16 characters, no white space |
| `validityTime` | `30` | whole seconds, > 0: the length of a time slot |
| `length` | `12` | 4…255 characters (beyond the hash length a token only repeats itself) |
| `alphabet` | `0-9a-zA-Z` (Base62) | the characters a token is made of |
| `hashAlgorithm` | `SHA256` | `SHA256`, `SHA384`, `SHA512`, `SHA3-256`, `SHA3-384` or `SHA3-512` |
| `tlsChannelBinding` | | refused if `true`: no OpenSSH peer can take part in it |

`hermod-ssh-totp new --config FILE` writes one with a random 32-character secret, owner-only:

```sh
hermod-ssh-totp new --config /etc/hermod-ssh-totp/alice.json --validity 30 --length 12
```

The tool **refuses a file that its group or anybody else may read or write** (on Linux and macOS),
just as OpenSSH refuses such a private key: the secret is all an attacker needs. It also refuses,
when it loads a file, everything the generator would refuse later, so a bad configuration is
reported at the first command and not at somebody's first sign-in.

**Paths** may hold `%u` (user), `%h` (host), `%%`, and a leading `~/`, as in `sshd_config` and
`ssh_config`. A user or host name that is not a plain name (anything with `/`, `..`, or a leading
`.`) is refused, so `PAM_USER=../root` cannot steer the path anywhere.

## Building and installing

The tool is a .NET 11 program that publishes **NativeAOT**: one native file of about 14 MB. It
needs no .NET runtime on the machine and starts in about 10 ms, which matters because `pam_exec`
and `ssh` start it at every sign-in. NativeAOT compiles for the platform it runs on, so a Linux
binary is built on Linux:

```sh
git clone --recurse-submodules https://github.com/Vanaheimr/SSHTOTPTool.git
cd SSHTOTPTool
sudo apt-get install clang zlib1g-dev            # NativeAOT's toolchain on Debian
dotnet publish SSHTOTPTool/SSHTOTPTool.csproj -c Release -r linux-x64 -o out
sudo install -m 0755 out/hermod-ssh-totp /usr/local/bin/hermod-ssh-totp
```

`out/` holds a few other files (`.dbg` symbols, `.pdb`s, a serial-port library Hermod brings
along). Only `hermod-ssh-totp` is needed. For `linux-arm64`, build on arm64. On Windows,
`-r win-x64` gives a native `hermod-ssh-totp.exe` in the same way, which needs the Visual Studio C++
build tools. Without NativeAOT, a framework-dependent `dotnet build` works everywhere .NET 11 is
installed; see the note on `pam_exec`'s environment under [Troubleshooting](#troubleshooting).

**A native binary needs the C library it was built against, or a newer one.** Built as above on
Debian 13, it needs glibc 2.38 or newer, and Ubuntu 22.04 (glibc 2.35) refuses it with
``version `GLIBC_2.38' not found``. That is fine for a binary that stays on the machine it was built
on, but not for one that is copied to others.

**The binaries the CI hands out are built the way .NET builds its own**: in .NET's cross-build
images, against the old sysroot they carry. Each CI run keeps them as artifacts:

| Artifact | Runs on | Needs |
|---|---|---|
| `hermod-ssh-totp-linux-x64` | every glibc distribution of the last years, x86-64 | glibc 2.27 or newer (Ubuntu 18.04, Debian 10, RHEL 8 and later); the CI fails the build if it asks for more |
| `hermod-ssh-totp-linux-musl-x64` | Alpine and other musl distributions, x86-64 | musl |
| `hermod-ssh-totp-win-x64` | Windows, as `ssh.exe`'s askpass | — |

On Linux, both need OpenSSL's `libssl` and `libcrypto` (1.1, 3 or 4), which .NET loads at run time
for the HMAC. Where OpenSSH is installed, `libcrypto` is there. On Alpine, add `libssl3` as well.

The same portable build at home, with Docker:

```sh
docker run --rm -v "$PWD:/src" -w /src mcr.microsoft.com/dotnet-buildtools/prereqs:azurelinux-3.0-net11.0-cross-amd64 sh -c '
  curl -sSL https://dot.net/v1/dotnet-install.sh | bash -s -- --channel 11.0 --install-dir /opt/dotnet &&
  git config --global --add safe.directory "*" &&
  /opt/dotnet/dotnet publish SSHTOTPTool/SSHTOTPTool.csproj -c Release -r linux-x64 -o out/linux-x64 \
      -p:SysRoot=/crossrootfs/x64 -p:LinkerFlavor=lld -p:ObjCopyName=llvm-objcopy'
```

For musl, use the image `…-cross-amd64-musl` and `-r linux-musl-x64`. The files in `out/` then
belong to root.

## The server: sshd and PAM

Tested by the CI on every commit, with the portable binaries above and the steps below
([e2e/openssh-pam-exec.sh](e2e/openssh-pam-exec.sh)):

| Distribution | OpenSSH | Linux-PAM | OpenSSL | Binary |
|---|---|---|---|---|
| Debian 12 (bookworm) | 9.2p1 | 1.5.2 | 3.0 | `linux-x64` |
| Debian 13 (trixie) | 10.0p2 | 1.7.0 | 3.5 | `linux-x64` |
| Ubuntu 22.04 | 8.9p1 | 1.4.0 | 3.0 | `linux-x64` |
| Ubuntu 24.04 | 9.6p1 | 1.5.3 | 3.0 | `linux-x64` |
| Fedora 45 | 10.6p1 | 1.7.2 | 4.0 | `linux-x64` |
| AlmaLinux 9 (RHEL 9 family) | 9.9p1 | 1.5.1 | 3.5 | `linux-x64` |
| Alpine 3.25 | 10.6p2 | 1.7.3 | 3.5 | `linux-musl-x64` |

`fedora:latest` and `alpine:latest` move along with their releases. askpass needs OpenSSH 8.4 or
newer on the client, for the `(user@host) ` in front of the prompt (see
[Troubleshooting](#troubleshooting)). The server side has no such lower limit.

**1. One configuration per user**, readable by root alone:

```sh
sudo install -d -m 0700 /etc/hermod-ssh-totp
sudo hermod-ssh-totp new --config /etc/hermod-ssh-totp/alice.json
```

**2. PAM.** sshd asks PAM under the service name `sshd`, whatever it is started as. Copies of the
binary and `SshdAuthPath` do not change that (checked against 10.0p2), so `/etc/pam.d/sshd` is the
file to change. Replace its `auth` lines with the two of
[examples/pam.d-sshd](examples/pam.d-sshd), and keep its `account`, `password` and `session` lines
as they are:

| Distribution | The `auth` lines to replace |
|---|---|
| Debian, Ubuntu | `@include common-auth` ([examples/pam.d-sshd](examples/pam.d-sshd) is the whole file for Debian 13) |
| Fedora, RHEL, AlmaLinux, Rocky | `auth substack password-auth` and `auth include postlogin` |
| Alpine | `auth include base-auth` |

The two lines that replace them:

```
auth  required  pam_exec.so expose_authtok quiet log=/var/log/hermod-ssh-totp.log /usr/local/bin/hermod-ssh-totp verify --config /etc/hermod-ssh-totp/%u.json
auth  optional  pam_permit.so
```

Alpine 3.25 and newer have no `/etc/pam.d/sshd` to begin with: their packages keep it in
`/usr/lib/pam.d/`, where the next update would overwrite a change. PAM reads that one only while
there is none in `/etc/pam.d/`, so copy it there first and change the copy:

```sh
sudo install -d /etc/pam.d
sudo cp /usr/lib/pam.d/sshd /etc/pam.d/sshd
```

About the two lines:

- `expose_authtok` makes pam_exec ask for the "password", always with its own fixed prompt
  `Password: `, and hand the answer to the tool on standard input. The exit code decides.
- `pam_permit.so` is not decoration. sshd calls `pam_setcred()` after a successful sign-in, and
  pam_exec has no credentials to set. Without a module that answers, the login fails *after* the
  token was accepted, with `PAM: pam_setcred(): Permission denied`.
- Drop `@include common-auth`. Otherwise PAM asks for the account password as well, and `pam_unix`
  receives the token as `PAM_AUTHTOK`.
- `%u` is not PAM's but the tool's own token, filled from `PAM_USER`.
- `log=` collects what the tool says (`accepted for alice`, `refused for alice: …`). Without it,
  pam_exec discards the output. The token itself is never written anywhere.

**3. sshd**, with [examples/sshd_config.d-hermod-ssh-totp.conf](examples/sshd_config.d-hermod-ssh-totp.conf)
in `/etc/ssh/sshd_config.d/`:

```
UsePAM                        yes
KbdInteractiveAuthentication  yes
PasswordAuthentication        no
AuthenticationMethods         publickey,keyboard-interactive:pam
```

The order of the factors is set by sshd, not by PAM: PAM is asked only after the key was accepted,
and asks for nothing but the token. If only some accounts should need a token, put
`AuthenticationMethods` into a `Match Group …` block.

```sh
sudo sshd -t && sudo systemctl reload ssh       # Debian, Ubuntu; "sshd" on Fedora and RHEL
```

On Alpine, the PAM-enabled sshd is a package of its own: `apk add openssh-server-pam` brings
`/usr/sbin/sshd.pam`, which OpenRC's `/etc/init.d/sshd` starts in place of the plain `sshd` once it
is installed. Check the configuration with `/usr/sbin/sshd.pam -t`.

Keep a root shell open until a sign-in with the token has worked.

## The client: ssh and SSH_ASKPASS

`ssh` starts the program in `SSH_ASKPASS` with the prompt as its only argument. With
`HERMOD_SSH_TOTP_CONFIG` set, the tool *is* that program. It answers a prompt for a one-time
password with the current token, and any other prompt (a host key question, a key passphrase) with
nothing. OpenSSH (8.4 and later) puts `(user@host) ` in front of a keyboard-interactive prompt, which
fills `%u` and `%h`. So one setting serves every server:

```sh
mkdir -p ~/.config/hermod-ssh-totp/server.example
install -m 0600 alice.json ~/.config/hermod-ssh-totp/server.example/alice.json   # the server's copy

SSH_ASKPASS=/usr/local/bin/hermod-ssh-totp \
SSH_ASKPASS_REQUIRE=force \
HERMOD_SSH_TOTP_CONFIG='~/.config/hermod-ssh-totp/%h/%u.json' \
ssh alice@server.example
```

`ssh_config` has no keyword for an askpass program, so use a wrapper or an alias.
[examples/ssh-totp](examples/ssh-totp) is one, and its default is exactly the path above:
`ssh-totp alice@server.example`.

- `SSH_ASKPASS_REQUIRE=force` sends every prompt to the askpass program. The tool declines a host key
  question, so connect once without the wrapper (or fill `known_hosts`) for a new host.
- `%h` is the host **as you typed it** (or its `HostKeyAlias`): `server.example` and its IP address
  are two different directories.
- The prompts the tool answers are a regular expression: by default `one-time`, `password`,
  `verification`, `code`, `otp`, `totp`, `token`. Override it with `HERMOD_SSH_TOTP_PROMPT` or
  `--prompt`.
- **Windows**: the Win32-OpenSSH `ssh.exe` (checked with 9.5p2) runs `SSH_ASKPASS` the same way.
  Set the three variables, with `SSH_ASKPASS` pointing at `hermod-ssh-totp.exe`.

## With Hermod on one end

**A Hermod SSH server** asks for the token with `HermodTotpKeyboardInteractive` as the second
factor:

```csharp
var config = TOTPConfig.Parse(JObject.Parse(File.ReadAllText("/etc/hermod-ssh-totp/alice.json")));

var authenticator = new SshAuthenticationPolicy()
                        .WithPublicKey(...)
                        .WithSecondFactor(user => new HermodTotpKeyboardInteractive(config));
```

Its prompt is `One-time password: `, which the tool's default pattern answers.

**A Hermod SSH client** answers with the same class:

```csharp
new SSHClientOptions {
    Username            = User_Id.Parse("alice"),
    Credentials         = [ key ],
    VerifyHostKey       = ...,
    KeyboardInteractive = HermodTotpKeyboardInteractive.Answer(config)
}
```

Where both ends are Hermod, prefer the session-bound `totp@open.charging.cloud`
(`SshSessionBoundTotp`), which keeps everything below.

## Security

- **No replay protection, by design.** A token is good for as long as its window lasts: its own
  slot and the ones on either side, so up to three times `validityTime`. Within that window it can
  be used again. **A short `validityTime` is what keeps the window small.** The tool remembers
  nothing, so it needs no state, no lock and no writable directory.
- **Not bound to the session.** A server that is not the one you meant (a phishing host, a
  man in the middle you accepted the host key of) receives a token it can use at the real server for
  as long as the window lasts. Host key checking is what protects you here. Between two Hermod ends,
  the session-bound `totp@open.charging.cloud` closes the gap.
- **It is a second factor.** Keep `AuthenticationMethods publickey,keyboard-interactive:pam`: the
  token alone is not enough, and neither is the key alone.
- **Guessing** is limited by sshd: `MaxAuthTries` per connection and `PerSourcePenalties` (OpenSSH
  9.8+) per address. A 12-character Base62 token has about 71 bits; a token of 6 digits would have
  about 20, so keep tokens long.
- **The secret files** must be owner-only, or the tool refuses them. On the server they sit in a
  directory root alone may enter. Treat the client's copy like a private key.
- Comparisons run in constant time, and the buffer the token is read into from standard input is
  zeroed after use.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `PAM: pam_setcred(): Permission denied` after the token | `auth optional pam_permit.so` is missing |
| sshd asks for a password and then the token | `@include common-auth` is still in `/etc/pam.d/sshd` |
| `PAM: System error for alice` in sshd's log for every wrong token | That is how pam_exec reports any non-zero exit code. `log=` says why |
| Nothing in the `log=` file | The PAM file is not the one sshd reads (`/etc/pam.d/sshd`), or `UsePAM no`, or `KbdInteractiveAuthentication no` |
| `… is accessible to others than its owner` | `chmod 600` the configuration |
| `names the user (%u), and no user name is known` (askpass) | The prompt lacks OpenSSH's `(user@host) ` (older ssh, or not keyboard-interactive). Give `--user`/`--host`, or use a path without tokens |
| ``version `GLIBC_2.38' not found`` | The binary was built on a newer distribution than the one it runs on. Use the portable `linux-x64` binary, or build it [the portable way](#building-and-installing) |
| `No usable version of libssl was found` | .NET finds no OpenSSL to compute the HMAC with. Install `libssl3` (Alpine), `libssl3`/`libssl3t64` (Debian, Ubuntu) or `openssl-libs` (Fedora, RHEL) |
| Nothing in the `log=` file on Alpine | Alpine's plain `sshd` is built without PAM. Install `openssh-server-pam` and run `/usr/sbin/sshd.pam` |
| `Bad configuration option: PerSourcePenalties` | That keyword exists from OpenSSH 9.8 on. An older sshd has no penalties to switch off, so leave it out |
| The login is dropped after a few failed attempts | `PerSourcePenalties` (OpenSSH 9.8+) punishes the address. That is intended |
| A framework-dependent build works by hand but not from pam_exec | pam_exec starts the program with an empty environment, so an apphost may not find the .NET runtime. Use the NativeAOT binary, or a wrapper that runs `/usr/share/dotnet/dotnet hermod-ssh-totp.dll` |

Exit codes: `0` accepted / written, `1` refused / not answered, `2` misconfigured (a message on
standard error says what).

## Command reference

```
hermod-ssh-totp verify   --config PATH [--user NAME]
    For sshd, through pam_exec: reads the token from standard input (up to a NUL, a line feed or
    the end) and exits 0 if it is the token of now, or of the slot before or after it. The user is
    PAM_USER unless --user names one. Refuses to run outside PAM's 'auth' stack (PAM_TYPE).

hermod-ssh-totp askpass  [--config PATH] [--prompt REGEX] [--user NAME] [--host NAME] PROMPT
hermod-ssh-totp PROMPT                     (as SSH_ASKPASS, with HERMOD_SSH_TOTP_CONFIG set)
    For ssh: writes the current token if PROMPT asks for a one-time password, nothing otherwise.

hermod-ssh-totp generate --config PATH [--user NAME] [--host NAME]
    Writes the current token.

hermod-ssh-totp new      --config PATH [--length N] [--validity SECONDS] [--alphabet CHARS]
                         [--hash SHA256|SHA384|SHA512|SHA3-256|SHA3-384|SHA3-512]
    Writes a new configuration with a random 32-character secret, owner-only, never over an
    existing file.

hermod-ssh-totp version | help
```

## Testing

- **Unit tests** (`SSHTOTPToolTests/`): every canonical vector of Hermod's
  `totp-test-vectors.json`, read through a configuration file. Also covered: the time window, every
  command as pam_exec, ssh and a person call it, the file mode check, path expansion with hostile
  names, and the tool as a real process, where a token on standard output must not carry a
  byte-order mark.

  ```sh
  dotnet test SSHTOTPToolTests/SSHTOTPToolTests.csproj
  ```

- **OpenSSH against OpenSSH** ([e2e/openssh-pam-exec.sh](e2e/openssh-pam-exec.sh)): the files of
  `examples/` used as they are, with users that are let in, a wrong token, the key alone and
  swapped tokens. It installs what it needs with apt, dnf or apk. It rewrites `/etc/pam.d/sshd`
  while it runs, so it runs in a container only. The CI runs it on every distribution of the
  table [above](#the-server-sshd-and-pam):

  ```sh
  docker run --rm -v "$PWD:/src" debian:13 bash /src/e2e/openssh-pam-exec.sh /src/out/linux-x64/hermod-ssh-totp
  docker run --rm -v "$PWD:/src" alpine sh -c 'apk add -q bash && bash /src/e2e/openssh-pam-exec.sh /src/out/linux-musl-x64/hermod-ssh-totp'
  ```

- **Hermod against OpenSSH** in
  [SSHConformanceTests](https://github.com/Vanaheimr/SSHConformanceTests)
  (`Tests/interop/OpenSshTotpInteropTests.cs`): the real ssh with this tool against a Hermod server,
  a Hermod client against the real sshd with this tool, and the two OpenSSH ends together.

## License

Apache License 2.0, see [LICENSE](LICENSE).
