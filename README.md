# Bridgefs

Mount a second Linux machine (the **client**) as a folder on the main
machine (the **host**). Any program executed from that folder runs on the
client, and a routing engine decides where commands that touch files on
both machines should run. See
[`Bridgefs Rust FUSE remote execution spec.md`](<./Bridgefs Rust FUSE remote execution spec.md>)
for the full design.

```sh
~/client/usr/bin/htop          # client's processes, in the host terminal
cd ~/client/srv/app && make    # builds on the client
cp ~/notes.txt ~/client/home/me/   # host -> client
```

## Prerequisites

- Linux on both machines, Rust toolchain (1.8x+) on the host.
- `/dev/fuse` and `fusermount3` on the host (`sudo apt install fuse3`).
- Passwordless SSH from host to client (see step 2 below).

## Connect to a client

### 1. Build and install

```sh
cargo build --release
sudo cp target/release/{bridge,bridgefs,bridge-run,bridged,bridge-sh,bridge-rg} /usr/local/bin/
```

`bridge` finds its sibling binaries (`bridgefs`, `bridge-run`) next to
itself, so all of them must live in the same directory.

### 2. Set up SSH key auth

```sh
ssh-keygen -t ed25519            # if you have no key yet
ssh-copy-id user@client          # paste the password once
ssh user@client 'echo ok'        # should print ok without a password
```

### 3. Write a config

Configs live in `~/.config/bridgefs/`; the file name is the mount's name.
The minimum viable config is just the host — mount path, agent location,
and remote root all have defaults:

```toml
# ~/.config/bridgefs/devbox.toml
[connection]
host = "user@client"
```

Useful overrides (all optional):

```toml
[connection]
host = "user@192.168.0.147"
agent_path = "~/.local/bin/bridged"   # where bridged lives on the client
remote_root = "/"                     # what the mount root shows
client_home = "/home/user"            # enables `~` in [routing].path_dirs

[mount]
path = "~/devbox"                     # where it mounts on the host (default ~/client)
exec_mode = "auto"                    # auto | stub-always | stub-never
```

Validate it before mounting:

```sh
bridge config check devbox
```

### 4. Install the agent and mount

```sh
bridge install-agent devbox   # scp's `bridged` to the client's agent_path
bridge mount devbox
```

`bridge mount` starts the daemon, which opens one SSH connection, mounts
FUSE, and serves a local control socket. Stop it with
`bridge umount devbox`. Check the state at any time:

```sh
bridge doctor devbox   # SSH, agent version, /dev/fuse, fusermount3
bridge status devbox   # connected?, RTT, exec mode, running processes
bridge ps devbox
```

### 5. Wire up your shell (optional but recommended)

```sh
eval "$(bridge shell-init bash)"   # bash, zsh, or fish
```

This makes `cd` into the mount swap `PATH` so client binaries
(`~/client/usr/bin`, `~/.local/bin`, …) resolve first and run on the
client — `claude`, `cargo`, `python3`, whatever the client has. Without
the hook, run executables by their mount path (`~/devbox/usr/bin/htop`).

### 6. Try it

```sh
cd ~/devbox/home/user
ls          # client directory listing
htop        # runs on the client, terminal on the host
cp file.txt ~/Downloads/      # streamed, hash-verified, resumable
```

## Daily use

| Task | Command |
| --- | --- |
| Mount / unmount | `bridge mount devbox` / `bridge umount devbox` |
| Run anything on the client | `bridge exec devbox make -C /srv/app` |
| Copy a file (streamed, resumable) | `bridge cp ~/devbox/home/user/big.iso ~/Downloads/` |
| See why a command runs where | `bridge route explain cp a ~/devbox/b` |
| Port forward to the client | `bridge forward devbox 8080` |
| Follow saved output | `bridge logs <run-id> -f` (needs `log_output = true`) |

## Routing

First match wins; `BRIDGE_ROUTE=remote|local` beats everything, then the
`[routing.llm]` list (always local), then rules, then
`[routing].default`, then the automatic policy. The automatic policy is
**client first**: a command runs on the client whenever it is available
there (executable reached through the mount, or known to exist on the
client), regardless of argument sides — only data-transfer commands are
excepted. Mixed `cp`/`mv`/`install` invocations stream through the
Transfer path (with `cp -p` preserving mode/mtime), and `rsync`/`scp`
run locally through the mount (they transfer data themselves).
`bridge route explain <cmd>` prints the decision and why.

`[routing.llm]` defaults to `claude`, `codex`, `gemini`, `aider`, `llm`,
`openai` — set `commands = []` if the tool only exists on the client.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `Permission denied (publickey)` | `ssh-copy-id user@client`; check `ssh -v user@client`. |
| `no such device` / mount fails, `/dev/fuse` missing | Enable the FUSE kernel module / install `fuse3`. `bridge doctor` reports it. |
| `fusermount3: not found` | `sudo apt install fuse3` (or put `fusermount3` in `PATH`). |
| `command not found` for a tool that exists on the client | The shell hook isn't loaded, or the tool lives outside the default `path_dirs` (`~/.local/bin`, `/usr/local/bin`, `/usr/bin`, `/bin`). Run `eval "$(bridge shell-init bash)"` in a new shell, or run it by mount path. |
| Stale behavior after a rebuild | Reinstall: `sudo cp target/release/{bridge,bridgefs,bridge-run,bridged} /usr/local/bin/` and re-run `bridge install-agent`. |
| `umount: device busy` | A shell's cwd is inside the mount. `bridge umount` lazy-detaches; `cd` out first for a clean unmount. |
| `bridge cp` errors with "no mount contains any path" | Pass paths *under the mount* (e.g. `~/devbox/...`), not `devbox:/path`. |
| Slow first `ls` after mount | Attribute cache is 1 s; subsequent operations are fast. High SSH RTT dominates per-op latency. |

## Testing without a second machine

Set `[connection] transport = "stdio"` and point `agent_path` at a local
`bridged` with `remote_root` set to a directory on the same machine:

```toml
[connection]
host = "loopback"
transport = "stdio"
agent_path = "/path/to/target/debug/bridged"
remote_root = "/tmp/client-root"
client_home = "/"
```

Then `bridge mount` works end to end (FUSE if `/dev/fuse` exists,
control-only otherwise). The loopback integration tests
(`crates/bridgefs/tests/loopback.rs`) exercise FS, exec, PTY and
transfers against a real `bridged` child process.

```sh
export CARGO_HOME=$PWD/.cargo-home   # needed if ~/.cargo is read-only
cargo build -p bridged
cargo test
```

## Programs

| Program | Runs on | Role |
| --- | --- | --- |
| `bridgefs` | Host | FUSE mount, SSH transport, control socket |
| `bridged` | Client | Filesystem, exec (pipes/PTY), transfers over stdio |
| `bridge-run` | Host | Shebang interpreter named in every exec stub |
| `bridge` | Host | `mount`, `status`, `cp`, `exec`, `route explain`, `doctor`, … |
| `bridge-sh`, `bridge-rg` | Host | Shell / ripgrep shims for AI harnesses |

Libraries: `bridge-proto` (wire protocol), `bridge-route` (pure routing —
rules, automatic policy, path translation; fully unit-tested),
`bridge-common` (config, paths, control-socket protocol, transfers).

## Status

Implemented: protocol + agent (FS incl. xattrs, exec pipes/PTY, signals,
windowed output, transfers with resume both ways), daemon (FUSE incl.
`__FMODE_EXEC` stubs, SSH/stdio transport with reconnect, control
socket), `bridge-run` (routing, relay, raw-mode PTY, signals, `cp`/`mv`
transfer), `bridge` CLI (mount/umount/status/ps/logs/exec/cp/route
explain/shell-init/install-agent/config check/doctor/forward),
`bridge-sh`, `bridge-rg`, shell hooks for bash/zsh/fish.

Known v1 limits: `Ask` prompts only on a TTY (otherwise Deny); file
locking is kernel-local; `bridge-sh` without `-c` falls back to a host
shell with PATH swapping; bulk host-side operations through the mount
(`rm -rf`, `find -delete`) are one round trip per file — prefer the
stub versions or `bridge exec`.

## License

Apache-2.0 — see [LICENSE](LICENSE).
