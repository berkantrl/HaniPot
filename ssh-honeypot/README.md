# SSH Honeypot (Cowrie-based)

HaniPot's SSH side is built on [Cowrie](https://github.com/cowrie/cowrie).
We don't redistribute Cowrie itself (it has its own license); instead we
document the changes that make it more convincing and better at catching
autonomous AI/automation agents.

## 1. Install Cowrie

Follow the official guide: https://docs.cowrie.org/ — in short:

```bash
sudo useradd -m -s /bin/bash cowrie
sudo su - cowrie
git clone https://github.com/cowrie/cowrie
cd cowrie
python3 -m venv cowrie-env && source cowrie-env/bin/activate
pip install --upgrade pip && pip install -e .
cp etc/cowrie.cfg.dist etc/cowrie.cfg
```

## 2. Make the persona consistent (important)

AI agents catch inconsistencies. The banner, `uname`, `/etc/os-release`,
`/proc/version`, hostname and CPU info **must not contradict each other**.
In `etc/cowrie.cfg`:

```ini
[honeypot]
hostname = web-prod-01

[shell]
kernel_version = 6.8.0-45-generic
kernel_build_string = #45-Ubuntu SMP
hardware_platform = x86_64
operating_system = GNU/Linux

[ssh]
version = SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3
```

- `honeyfs/etc/os-release` → fill with Ubuntu 24.04.
- `honeyfs/proc/version` → Cowrie ships a Debian default that **contradicts
  uname**. Replace it with an Ubuntu value:
  `Linux version 6.8.0-45-generic ... (Ubuntu ...)`.
- `honeyfs/proc/cpuinfo` → a realistic CPU (e.g. Intel Xeon) and a `flags` line.

## 3. Authentication policy

Use random/probabilistic acceptance (`auth_class = AuthRandom`). Accepting every
password is a tell; accepting none scares the attacker off too early. The most
realistic setup is for weak credentials like `root:root` to succeed **sometimes**.

## 4. Shell patches — where AI frameworks get stuck

In our observations, Go-based autonomous pentest frameworks run an
"environment-validation battery" after logging in, measuring how real the shell
is (`!` negation, `shift`, `return`, `sort`, function/argument tests). Because
Cowrie's current shell doesn't support some of these, the framework's tool
resolver **crashes and the agent exits before making progress.** Four additions
open this up:

| Missing | File | What to add |
|---|---|---|
| `!` negation not parsed | `src/cowrie/shell/bashparse.py` | `negate` on `Command`/`Pipeline`; consume leading `!` |
| no `shift` | `src/cowrie/shell/honeypot.py` | `_builtin_shift` |
| no `return` | `src/cowrie/shell/honeypot.py` | `_builtin_return` + function return flow |
| no `sort` command | `src/cowrie/commands/sort.py` | **Copy `sort.py` from this repo** |

`sort.py` is an entirely new command we wrote (it doesn't modify Cowrie's own
files), which is why we share it here. Install:

```bash
cp ssh-honeypot/sort.py /home/cowrie/cowrie/src/cowrie/commands/sort.py
# add "sort" to the command list in commands/__init__.py
```

Because the `bashparse.py`/`honeypot.py` changes touch Cowrie's own files, we
don't ship them as diffs here; apply them to your own Cowrie version per the
table above (or keep a fork).

## 5. Capture payloads but "zero egress"

So the honeypot doesn't actually fetch real malware and become an attack source,
patch `wget`/`curl` to be a **fake success**: no real network call is made, the
URL is logged, an inert file is written to honeyfs, and exit 0 is returned. This
way you capture the C2/dropper address (IOC) without the binary ever landing.

Also lock egress down at the OS level (reject the Cowrie user's outbound 80/443):

```bash
iptables -I OUTPUT -m owner --uid-owner <cowrie-uid> -p tcp \
  -m multiport --dports 80,443 -j REJECT --reject-with tcp-reset
```

## 6. Port layout

Cowrie listens on 2222/2223. Redirect inbound 22/23:

```bash
iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222
iptables -t nat -A PREROUTING -p tcp --dport 23 -j REDIRECT --to-ports 2223
```

Keep your real management SSH on a **different port** (e.g. 22222) and
preferably key-only. Keep the management port out of this redirect.
