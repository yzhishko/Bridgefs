# Bridgefs: Rust FUSE remote execution spec

Dec 18, 2026 · @Yury Zhyshko

## Overview

Bridgefs mounts a second Linux machine (the **client**) as a folder on the main machine (the **host**). Any program executed from that folder runs on the client, and a routing engine decides where commands that touch files on both machines should run.

Example: with the client mounted at `~/client`, running `~/client/usr/bin/htop` shows the client’s processes in the host’s terminal. Inside `~/client/srv/app`, typing `make` builds on the client. `cp ~/notes.txt ~/client/home/me/` copies from host to client.

### Goals

1. Present the client’s filesystem at a host path with normal read and write semantics.
2. Run any executable under the mount on the client, whoever launches it: a shell, a script, an editor or a build tool.
3. Forward stdin, stdout, stderr, exit codes, signals and terminal size so remote programs behave like local ones, including full-screen programs such as vim and htop.
4. Route each command to the client, the host or a transfer path using configurable rules, with a sane automatic default.
5. Make cross-machine file copies fast and resumable.
6. Reuse SSH for authentication. Open no new network ports.

### Non-goals for v1

- A single system image: no process migration, shared memory or merged process tables.
- Splitting one process across machines.
- More than one client per mount daemon. Several daemons can run side by side.
- Hosts or clients other than Linux.
- Executing host files on the client through a reverse mount (see Open questions).

### Terms

| Term | Meaning |
| --- | --- |
| Host | The machine where the user works and where the mount lives |
| Client | The machine whose files and CPUs are exposed |
| Mount | The host folder that shows the client’s filesystem, `~/client` by default |
| Client path | A path as the client sees it, such as `/usr/bin/ls` |
| Mount path | The same file as the host sees it, such as `~/client/usr/bin/ls` |
| Stub | A tiny script the mount shows in place of an executable when the kernel executes it |

## Architecture

Bridgefs has four programs and one shared library. One SSH connection carries all traffic. The host daemon owns that connection, and everything else on the host talks to the daemon through a local Unix socket.

*Diagram: One SSH connection carries all host-to-client traffic (Bridgefs architecture · host, client, one SSH link)*

Every path from a host program to the client passes through the daemon, and only the daemon talks to the agent.

| Program | Runs on | Role |
| --- | --- | --- |
| `bridgefs` (daemon) | Host | Mounts the FUSE filesystem, owns the SSH connection, multiplexes filesystem and exec traffic, serves the local socket |
| `bridged` (agent) | Client | Started over SSH. Performs filesystem calls, spawns processes with pipes or a PTY, streams their I/O |
| `bridge-run` | Host | Shebang interpreter named in every stub. Asks the router where to run, then runs locally or relays I/O for a remote run |
| `bridge` (CLI) | Host | Mount and unmount, status, `route explain`, `cp`, `exec`, shell setup, `doctor` |
| `bridge-route` (library) | Host | Pure routing logic: rules, path classification and translation. No I/O, fully unit-tested |

### Lifecycle

1. `bridge mount` reads the config and starts `bridgefs`.
2. `bridgefs` runs `ssh <host> <agent_path> serve --stdio` and exchanges `Hello` messages to agree on protocol version and capabilities.
3. `bridgefs` mounts FUSE at the mount path and opens its control socket at `$XDG_RUNTIME_DIR/bridgefs/<name>.sock`.
4. Filesystem calls from any host process go through FUSE to the daemon, over SSH to the agent, and back.
5. Executing a file under the mount launches `bridge-run`, which connects to the control socket and asks for a routing decision (see Exec interception).
6. `bridge umount` (or SIGTERM) stops new execs, lets running remote processes finish for a grace period of 10 seconds, sends them SIGHUP, unmounts and closes SSH.

## FUSE filesystem

The daemon implements the `fuser::Filesystem` trait and maps every operation one-to-one onto an agent request. Normal reads return the file’s real bytes. Only an open made by the kernel for execution returns a stub (see Exec interception).

### Operations

| Group | FUSE operations | v1 |
| --- | --- | --- |
| Metadata | `lookup`, `getattr`, `setattr`, `statfs`, `forget` | Yes |
| Directories | `readdir`/`readdirplus`, `mkdir`, `rmdir`, `opendir`, `releasedir` | Yes |
| Files | `open`, `read`, `write`, `create`, `flush`, `fsync`, `release`, `unlink`, `rename` (with `RENAME_NOREPLACE`), `fallocate` | Yes |
| Links | `symlink`, `readlink`, `link` | Yes |
| Extended attributes | `getxattr`, `setxattr`, `listxattr`, `removexattr` | v2 |
| Locks | `getlk`, `setlk`, `flock` | v2, local-only advisory locks in v1 |
| Special files | Device nodes, FIFOs, sockets | Listed in `readdir`; `open` returns `EPERM` |

### Inodes

- The daemon keeps a table from FUSE inode number to `(client dev, client ino)` plus the last known client path.
- The agent resolves by path but returns `(dev, ino)` with every entry, so renames done on the client are detected on the next lookup.
- Entries are dropped when the kernel’s `forget` count reaches zero.

### Caching and consistency

- Attribute and entry timeouts: 1 s by default (`attr_ttl_ms`).
- Close-to-open consistency: `open` revalidates attributes, and `flush` and `release` push dirty data before returning.
- Reads: the agent reads ahead in 1 MiB chunks. The kernel page cache is kept across opens only while `mtime` and size are unchanged.
- Writes: buffered in the daemon up to 4 MiB per handle, sent on `flush`, `fsync`, `release` or when the buffer is full.
- v2: the agent watches open directories with inotify and pushes invalidations, which the daemon applies with `notify_inval_inode` and `notify_inval_entry`.

### Symlinks

Absolute symlink targets are rewritten so they stay on the client. On the client, `/usr/bin/python3 -> /usr/bin/python3.12` would otherwise resolve to the host’s own `/usr/bin/python3.12`.

- `readlink` returns the target prefixed with the mount path: `~/client/usr/bin/python3.12`.
- `symlink` strips the mount prefix before creating the link, so links made from the host work on the client.
- Relative targets pass through unchanged.

### Ownership and permissions

- `uid_map = "current-user"` (default) shows files owned by the SSH user as owned by the host user, and leaves every other owner unchanged.
- The agent runs as the SSH user, so the client’s own permission checks apply. The daemon mounts with `default_permissions` off and returns the agent’s `EACCES` or `EPERM` as is.
- Mount options: `nosuid`, `nodev`, `noatime`. No `allow_other` unless configured.

### Excluded paths

By default `/proc`, `/sys`, `/dev` and `/run` show as empty directories. Their contents change on every read and make tools such as `find` or `du` hang. The `exclude` list in the config changes this.

## Exec interception

When the kernel executes a file under the mount, the daemon serves a two-line stub instead of the file’s real bytes. The kernel then runs `bridge-run`, which hands the command to the client. Because this happens inside `execve`, it works for every launcher, not only the shell.

### Detecting an exec

`execve` opens the file with the internal flag `__FMODE_EXEC` (`0x20`), and FUSE passes it through in the `open` flags. On such an open the daemon:

1. Checks that the file is a regular file with an execute bit set. Otherwise it serves real bytes.
2. Returns a handle marked `FOPEN_DIRECT_IO`, so the kernel reads from the daemon and not from a page cache that may hold the real bytes.
3. Serves this stub from that handle:

```
#!/usr/local/bin/bridge-run
# bridgefs stub
```

The kernel then runs `bridge-run <mount path of the file> <original args...>`. `getattr` keeps reporting the real size, and a normal `open` keeps returning real bytes, so `cp`, `sha256sum` and `file` see the true binary.

**Fallback.** If milestone 0 shows that `__FMODE_EXEC` is not visible on a target kernel, `exec_mode = "stub-always"` serves stubs for every open of an executable and exposes the real bytes under `~/client/.bridge/raw/`. The daemon logs which mode is active at startup.

### bridge-run

1. Parse `argv[1]` as the mount path of the executable and the rest as the original arguments.
2. Collect context: current directory, environment, whether stdin, stdout and stderr are TTYs, terminal size.
3. Connect to the control socket and send `RouteRequest`. If `BRIDGE_ROUTE` is set (`remote`, `local`), skip the rules.
4. Act on the decision:
   - **Remote:** send `ExecRequest` and relay I/O until `Exit` arrives.
   - **Local:** find the command with the same name on the host’s original `PATH` (saved in `BRIDGE_ORIG_PATH`) and `execvp` it with unchanged arguments.
   - **Transfer:** run the optimized copy described under File transfer.
   - **Ask:** prompt on `/dev/tty`. With no TTY, treat as Deny.
   - **Deny:** print the matching rule name and exit 126.
5. Exit with the remote program’s code. A remote death by signal N exits 128 + N. A lost connection exits 255 with a one-line message, as `ssh` does.

### Seeing client output on the host

Everything a remote program prints appears live in the host terminal that ran it, as if it ran locally.

- **Streaming.** The agent reads the process’s output in chunks of up to 32 KiB and sends each chunk as soon as it arrives. It does not wait for the process to end. `bridge-run` writes each chunk to its own stdout or stderr straight away.
- **Separate streams.** Without a TTY, stdout and stderr are separate pipes and separate channels. `make 2> errors.log` and `cmd | grep` behave as they do locally.
- **Terminal programs.** When stdout is a TTY, the agent runs the program on a PTY and `bridge-run` puts the host terminal in raw mode. Colors, progress bars, `vim`, `htop` and `less` render correctly. `TERM` is forwarded so the client draws for the right terminal.
- **Terminal size.** `bridge-run` forwards `SIGWINCH` as `Resize`, so full-screen programs redraw when the window changes.
- **Line order.** Under a PTY both streams share one channel, so their order is exact. With pipes, each stream is in order but the two can interleave differently than on a local run.
- **Errors from Bridgefs itself** are prefixed `bridge:` and go to stderr, so they never mix into a program’s stdout.
- **Output log (optional).** With `log_output = true`, the daemon also copies the output of every remote run into `~/.local/state/bridgefs/runs/<id>.log`. `bridge logs <id>` prints it and `bridge logs -f <id>` follows a running process.
- **Background runs.** `bridge ps` lists running remote processes with their command, client PID and run ID. `bridge attach <id>` reconnects a terminal to one whose `bridge-run` was closed while it still ran (v2).

### Input and signals

- Stdin is streamed to the remote process. End of input sends `StdinEof`, which closes the remote pipe. Under a PTY it is delivered as the terminal’s end-of-file character.
- `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` received by `bridge-run` are forwarded as `Signal` to the remote process group.
- Under a PTY, Ctrl-C and Ctrl-Z are bytes that the remote terminal turns into signals. Suspending the local `bridge-run` with job control is not supported in v1.

### Environment

Forwarded by default: `TERM`, `COLORTERM`, `LANG`, `LC_*`, `TZ`, plus names listed in `[env].forward`. `PATH`, `HOME`, `USER` and `SHELL` come from the client’s login environment.

## Routing

Every exec that reaches `bridge-run` gets one of five decisions: Remote, Local, Transfer, Ask or Deny. User rules are checked first, in order, and the first match wins. If none matches, the automatic policy decides by where the command’s paths live.

*Diagram: Forced choices and rules win; paths decide the rest (Routing decision flow · 5 questions, 6 outcomes)*

The first question answered yes decides. Only when no override or rule applies do the command’s paths choose the side.

### Commands typed inside the mount

Host commands such as `/usr/bin/ls` never touch the mount, so FUSE alone cannot catch them. Shell integration closes the gap.

- `eval "$(bridge shell-init zsh)"` (also `bash` and `fish`) installs a hook that runs on every directory change.
- While the current directory is inside the mount, the hook saves the host `PATH` in `BRIDGE_ORIG_PATH` and puts the client’s command folders first: `~/client/usr/local/bin:~/client/usr/bin:~/client/bin`. The list comes from `[routing].path_dirs`.
- Typing `ls` then resolves to `~/client/usr/bin/ls`. The kernel executes it, gets a stub, and the command reaches the router like any other.
- Leaving the mount restores the host `PATH`.
- Shell builtins (`cd`, `echo`, `export`) always run in the host shell.
- The prompt can show where commands will run: `bridge shell-init` sets `BRIDGE_SIDE=client` for prompt themes.

### Inputs to a decision

| Input | Source |
| --- | --- |
| Command name | Base name of the executable, such as `cp` |
| Executable location | Always `client` for a stub; recorded for rules and logs |
| Current directory side | `client` if inside the mount, else `host` |
| Argument sides | Each path-like argument classified as `client` or `host` (see Path translation) |
| Summary of arguments | `none`, `client`, `host` or `mixed` |
| TTY | Whether stdin and stdout are terminals |
| Size | Total size of `host` and `client` file arguments, measured only when a rule or the policy asks |

### Automatic policy

Client first: a command runs on the client whenever it is available there —
its executable was reached through the mount, or it is known to exist on
the client, or the current directory is inside the mount. Only commands
that move data between the two sides are kept off the client:

1. `cp`, `mv`, `install` with mixed host/client arguments → **Transfer** (streamed, resumable). Single-sided invocations run where the data already lives (**Remote** for client paths, **Local** for host paths).
2. `rsync` / `scp` → **Local**, through the mount: they transfer data themselves and must see both sides.
3. The executable came through the mount, or the command exists on the client → **Remote**, regardless of the argument sides. Host path arguments are translated and warned about (`host path … is not visible on the client`).
4. The current directory is inside the mount → **Remote**.
5. The command does not exist on the host → **Remote** (the client is the only place it could exist).
6. Otherwise → **Local**.

### Rules

Rules live in `[[routing.rule]]` tables in the config. Each has an optional `name`, any of the match fields below and one `action`. Every match field given must match.

| Field | Type | Matches when |
| --- | --- | --- |
| `commands` | list of globs | The command name matches any glob |
| `exe` | list of globs | The executable’s client path matches |
| `cwd` | `client` or `host` | The current directory is on that side |
| `cwd_glob` | list of globs | The current directory’s client path matches |
| `args` | `none`, `client`, `host`, `mixed` | The summary of arguments matches |
| `tty` | bool | TTY state matches |
| `min_size` | size such as `64MiB` | Total size of file arguments is at least this |
| `action` | `remote`, `local`, `transfer`, `ask`, `deny`, `auto` | (the decision) |

### Overrides and debugging

- `BRIDGE_ROUTE=remote cmd` or `BRIDGE_ROUTE=local cmd` forces one run.
- `bridge route explain -- cp a.txt ~/client/tmp/` prints the inputs, each rule checked, the matching rule and the decision, without running anything.
- Every decision is logged at debug level with the rule name.

## AI agent harnesses

When an agent harness such as Claude Code, Codex CLI or Aider works inside the mount, every command it runs uses the client’s CPU, memory and disk. The harness itself and its model API calls stay on the host. API keys never leave the host.

### What runs where

| Activity | Runs on | Mechanism |
| --- | --- | --- |
| The harness process and its model API calls | Host | Started normally on the host; never under the mount |
| Shell commands the agent runs: builds, tests, `git`, package installs, scripts | Client | `bridge-sh` sends the whole command string to the client |
| The harness’s file tools: read, write, edit | Host process, client files | Go through the FUSE mount |
| The harness’s search tools, such as a bundled ripgrep | Host process, client files | Read through the mount; see Search below |
| MCP servers and subagents the harness starts | Host | Spawned directly by the harness, not through its shell |
| LLM tools the agent runs as commands, such as `claude -p`, `codex exec`, `llm` | Host | The `[routing.llm]` list |

### Why the shell hook is not enough

Harnesses run commands with a non-interactive shell, typically `bash -c '<command>'`. That shell never runs the interactive hook from `bridge shell-init`, so the `PATH` swap never happens and host binaries would run on the host.

### bridge-sh

`bridge-sh` is a shell shim that the harness uses as its shell. Most harnesses take their shell from `$SHELL` or from a setting.

1. Called as `bridge-sh -c '<command string>'`, it checks the current directory.
2. **Outside the mount:** it runs the real host shell (`/bin/bash` by default) with the same arguments. Nothing changes.
3. **Inside the mount, LLM command:** if the first command in the string is on the `[routing.llm]` list, or the string starts with `BRIDGE_ROUTE=local`, it runs on the host shell.
4. **Inside the mount, anything else:** it rewrites every occurrence of the absolute mount path in the string to the client path, then sends `Exec { argv: [client_shell, "-c", string], cwd: <client path> }`. Pipes, `&&`, `cd`, redirects and environment assignments all run on the client in one round trip.
5. Output streams back and the exit code is returned, so the harness captures results exactly as it would locally.

**Persistent shells.** Some harnesses keep one long-lived shell and write commands to its stdin. Started without `-c`, `bridge-sh` runs the host bash with a `DEBUG` trap under `shopt -s extdebug`. Before each command, the trap checks the current directory. Inside the mount, it runs the command through `bridge exec` and skips the local copy. This handles commands one at a time, so the two sides of a pipeline are routed separately. The `-c` path above is preferred when the harness supports it.

### LLM commands stay on the host

```toml
[routing.llm]
commands = ["claude", "codex", "gemini", "aider", "llm", "openai"]
```

- The list is checked by `bridge-sh` and by `bridge-run`, directly after `BRIDGE_ROUTE` and before user rules.
- Commands the agent writes itself that call a model API, such as `curl` to an API endpoint inside a test script, still run on the client. Only commands on the list, or marked `BRIDGE_ROUTE=local`, stay on the host.
- If the model server itself runs on the client, for example `ollama`, leave it off the list.

### Consequences for agent work

- **Local servers.** A dev server the agent starts runs on the client. The agent’s own `curl localhost:3000` also runs on the client, so they match. A harness’s built-in web fetch tool runs on the host and needs `bridge forward 3000` to reach it. That command forwards the port over the existing SSH connection.
- **Search.** A harness’s bundled ripgrep reads every file through the mount, which is slow on large trees. If the harness can use a ripgrep from `PATH` instead, point it at `bridge-rg`. That shim runs `rg` on the client when all its paths are under the mount.
- **Secrets.** The environment allowlist keeps model API keys on the host. Names matching `*_API_KEY`, `*_TOKEN` and `*_SECRET` are never forwarded unless listed one by one in `[env].forward`, and `bridge config check` warns when they are.
- **Git.** `git` runs on the client, so pushing needs credentials set up on the client.

### Setup

```
bridge mount devbox
cd ~/client/srv/app
SHELL="$(command -v bridge-sh)" claude
```

`bridge doctor devbox --harness` checks the setup by running `bridge-sh -c 'hostname'` from inside the mount and confirming that it reports the client. `bridge-sh`, `bridge-rg` and `bridge forward` ship in milestone M5.

## Path translation

Before a remote run, `bridge-run` rewrites every argument that names a file under the mount into the client’s own path. Paths outside the mount are left alone and flagged, because the client cannot see them.

### Finding path arguments

An argument is treated as a path when any of these holds:

- It starts with `/`, `./`, `../` or `~`.
- It is an option of the form `--name=value` or `-Xvalue` whose value meets the rule above. Only the value is translated.
- It names a file or folder that exists relative to the current directory (one `stat` through the mount or on the host).

Everything else, such as `-la` or a search pattern, passes through unchanged. Rules can switch detection off for a command with `translate = false`, for tools whose arguments only look like paths.

### Translation

| Argument on the host | Side | Sent to the client as |
| --- | --- | --- |
| `~/client/etc/hosts` | client | `/etc/hosts` |
| `/home/me/client/var/log` (mount path spelled out) | client | `/var/log` |
| `--config=~/client/srv/app.toml` | client | `--config=/srv/app.toml` |
| `notes.txt` with current directory `~/client/home/me` | client | `notes.txt` (unchanged; the remote run starts in `/home/me`) |
| `../../tmp/x` from `~/client/home/me` | client | unchanged; resolves to `/tmp/x` on the client too |
| `/etc/hosts` | host | unchanged, with a warning |
| `~/report.pdf` | host | expanded to `/home/me/report.pdf`, with a warning |

### Rules

1. Translation is purely textual after `~` expansion and normalization of `.` and `..`. It never follows symlinks, so the client resolves them itself.
2. A relative path that climbs out of the mount (`../../..` from near the mount root) is classified `host`.
3. The current directory is translated the same way. Starting a remote run from outside the mount uses the client user’s home directory.
4. Environment values are not translated in v1.
5. Translation lives in `bridge-route` as pure functions, `classify(arg, cwd, mount) -> Side` and `to_client(path, mount) -> PathBuf`, with property tests for round trips.

## Agent and protocol

The agent speaks a framed, multiplexed binary protocol over the stdin and stdout of one SSH session. Many filesystem calls and exec streams share that single connection, so starting a remote command costs one round trip, not a new SSH handshake.

### Transport

- The daemon spawns `ssh -T -o ServerAliveInterval=15 <host> <agent_path> serve --stdio`, using the user’s normal SSH config, keys and agent.
- `bridge install-agent` copies a statically linked `bridged` (musl target) for the client’s architecture to `agent_path` over SSH.
- The agent logs to stderr, which the daemon forwards to its own log with an `agent:` prefix.

### Framing

Each frame is: a 4-byte big-endian length, a 4-byte stream ID, then a message encoded with `postcard` (serde). The maximum frame size is 1 MiB. Stream 0 is the control stream. Filesystem requests use odd stream IDs chosen by the daemon. Each exec gets its own stream.

### Messages

| Group | Daemon → agent | Agent → daemon |
| --- | --- | --- |
| Session | `Hello { version, caps }`, `Ping` | `Hello { version, caps, arch, os }`, `Pong` |
| Filesystem | `Lookup`, `Getattr`, `Setattr`, `Readdir`, `Open`, `Read`, `Write`, `Create`, `Flush`, `Fsync`, `Release`, `Unlink`, `Rename`, `Mkdir`, `Rmdir`, `Symlink`, `Readlink`, `Link`, `Statfs` | `Ok(payload)` or `Err(errno)` with the request ID |
| Exec | `Exec { argv, cwd, env, pty: Option<WinSize> }`, `Stdin(bytes)`, `StdinEof`, `Signal(n)`, `Resize(WinSize)` | `Started { pid }`, `Stdout(bytes)`, `Stderr(bytes)`, `Exit { code \| signal }` |
| Transfer | `PutStart { path, size, mode }`, `PutChunk`, `PutEnd { blake3 }`, `Get { path, offset }`, `CopyWithin { from, to }`, `HashRange` | `GetChunk`, `GetEnd { blake3 }`, `Ok`, `Err` |
| Watch (v2) | `Watch { path }`, `Unwatch` | `Changed { path, kind }` |

### Flow control

- Each exec stream has a 256 KiB window per direction. The receiver returns `WindowUpdate(n)` as it writes data out, so a slow terminal on the host slows the remote program instead of filling memory.
- Filesystem reads are limited to 8 in flight per open file.

### Versioning

`Hello` carries a protocol version and a capability set, such as `pty`, `watch`, `copy_within`. The daemon refuses an agent with a different major version and tells the user to run `bridge install-agent`. Optional features are used only when both sides list them.

### Agent internals

- Single process, `tokio` runtime. Filesystem calls run on a blocking pool with `std::fs` and `nix`.
- Execs use `tokio::process` with pipes, or `nix::pty::openpty` plus `setsid` and `TIOCSCTTY` for PTY runs. Each exec runs in its own process group so `Signal` reaches the whole group.
- When the SSH connection drops, the agent sends SIGHUP to every process group it started and exits.

## File transfer

Any program can copy between machines through the mount with no special support. The Transfer decision and `bridge cp` add a faster path for large files, resumable copies and copies that stay on the client.

### Paths a copy can take

| Source → destination | Default path | Why |
| --- | --- | --- |
| Host → client, under `large_file_threshold` | `cp` on the host through the mount | Simple, and fast enough for small files |
| Host → client, at or above the threshold | Streamed `Put` | Large chunks, no FUSE overhead, resumable |
| Client → host, at or above the threshold | Streamed `Get` | Same |
| Client → client | `CopyWithin` on the agent | Data never crosses the network |
| Host → host | Host `cp` | Bridgefs is not involved |

The default threshold is 64 MiB.

### Streamed transfers

1. Files are sent in 1 MiB chunks with up to 8 chunks in flight.
2. Data is written to `<dest>.bridge-part` and renamed into place after the BLAKE3 hash of the whole file matches on both sides.
3. If a `.bridge-part` file exists, the sender asks for a hash of its contents and resumes from its end when the hashes match. Otherwise it starts over.
4. Mode bits and modification time are copied. With `-a`, owner and group are copied when permitted.
5. Folders are copied recursively, with up to 4 files in flight at once.

### Semantics for cp and mv

- The Transfer action parses the usual `cp` and `mv` flags it supports (`-r`, `-R`, `-a`, `-p`, `-f`, `-n`, `-v`, `-t`). Any other flag makes it fall back to Local, so the real `cp` runs through the mount with exact behavior.
- `mv` across machines is a copy, then a delete of the source after the copy is verified. `mv` within one machine is a single `rename`.
- `rsync` and `scp` with mixed arguments are routed Local by default. They run through the mount, and `rsync --inplace` gives incremental updates.

### Progress

With a TTY, transfers show one progress line per file: name, bytes done, rate and time left. Without a TTY they print nothing except errors, like `cp`. `bridge cp --progress` forces the line on.

## Configuration

Configuration is one TOML file per client at `~/.config/bridgefs/<name>.toml`. `bridge mount <name>` loads it. Every key has a default, so a file with only `[connection].host` works.

```toml
[connection]
host = "devbox"                    # SSH alias or user@host
agent_path = "~/.local/bin/bridged"
remote_root = "/"                  # client folder shown at the mount root

[mount]
path = "~/client"
exec_mode = "auto"                 # auto | stub-always | off
attr_ttl_ms = 1000
uid_map = "current-user"           # current-user | none
exclude = ["/proc", "/sys", "/dev", "/run"]
allow_other = false

[output]
log_output = false                 # copy remote output to run logs
log_retention_days = 7

[env]
forward = ["EDITOR", "GIT_*"]       # added to TERM, COLORTERM, LANG, LC_*, TZ

[routing]
default = "auto"                   # auto | remote | local
path_dirs = ["/usr/local/bin", "/usr/bin", "/bin"]
large_file_threshold = "64MiB"
warn_mixed = true

[[routing.rule]]
name = "GUI editors open on the host"
commands = ["code", "subl", "gedit"]
action = "local"

[[routing.rule]]
name = "Big copies use streamed transfer"
commands = ["cp", "mv"]
args = "mixed"
action = "transfer"

[[routing.rule]]
name = "Confirm privileged commands"
commands = ["sudo", "su", "reboot", "shutdown"]
action = "ask"

[[routing.rule]]
name = "Builds in the project run on the client"
cwd_glob = ["/srv/**"]
commands = ["make", "cargo", "npm"]
action = "remote"
```

### Validation

- `bridge config check <name>` parses the file, lists unknown keys and invalid globs, and prints the rules in the order they apply.
- Unknown keys are an error, not a warning, so typos in rule fields cannot silently disable a rule.
- The daemon reloads the file on SIGHUP. Routing changes apply to the next exec. Mount changes need a remount.

## CLI

`bridge` is the only command users type. It is built with `clap` and talks to running daemons through their control sockets.

| Command | What it does |
| --- | --- |
| `bridge mount <name> [--foreground]` | Start the daemon for one config and mount it |
| `bridge umount <name>` | Stop new execs, wait up to 10 s for running ones, unmount |
| `bridge status [<name>]` | Show connection state, round-trip time, exec mode, open files, running remote processes |
| `bridge ps [<name>]` | List running remote processes: run ID, client PID, command, start time |
| `bridge logs [-f] <run id>` | Print or follow a run’s saved output (needs `log_output = true`) |
| `bridge exec <name> -- <cmd...>` | Run a command on the client from anywhere, without the mount |
| `bridge cp [-r] [-a] [--progress] <src...> <dest>` | Streamed copy with resume; paths under the mount are client paths |
| `bridge route explain -- <cmd...>` | Show the routing decision and why, without running |
| `bridge shell-init <bash \| zsh \| fish>` | Print the shell hook to `eval` from the shell’s startup file |
| `bridge install-agent <name>` | Copy the right `bridged` build to the client |
| `bridge config check <name>` | Validate a config file |
| `bridge doctor <name>` | Check SSH, agent version, `/dev/fuse`, `fusermount3`, exec detection, socket permissions; print fixes |

### Example session

```
$ bridge mount devbox
mounted devbox at /home/me/client (exec mode: auto, rtt 2.1 ms)
$ cd ~/client/srv/app
(devbox) $ make -j16          # runs on devbox, output streams here
(devbox) $ cp ~/data.csv .     # host to client, routed Transfer
(devbox) $ bridge route explain -- code .
rule "GUI editors open on the host" matched: local
```

## Security

Bridgefs gives every host process the user runs the power to read, write and execute on the client as the SSH user. It adds no access beyond what that SSH login already has, and it opens no network ports.

| Concern | Measure |
| --- | --- |
| Network exposure | All traffic runs inside the user’s SSH session. The agent never listens on a port. |
| Other host users | The control socket is mode `0600` in `$XDG_RUNTIME_DIR`, and the daemon checks the caller’s UID with `SO_PEERCRED`. The mount is private unless `allow_other = true`. |
| Privilege on the host | The mount uses `nosuid` and `nodev`, so a setuid binary on the client cannot gain privilege on the host. |
| Privilege on the client | The agent runs as the SSH user. `sudo` on the client goes through its normal prompt, and the default config routes it to Ask. |
| Surprise remote runs | Any host program that executes a file under the mount runs code on the client. `exec_mode = "off"` gives a files-only mount. `bridge status` shows the active mode. |
| Environment leaks | Only the allowlisted variables are forwarded. Tokens such as `AWS_*` or `GITHUB_TOKEN` are never sent unless added to `[env].forward`. |
| Output logs | Off by default. When on, files are created with mode `0600` and removed after `log_retention_days`. |
| Agent integrity | `bridge install-agent` checks the BLAKE3 hash of the copied binary against the one bundled with the release. |

## Failure handling and testing

A lost connection must never hang the host: filesystem calls fail with `EIO` after a timeout, and remote runs end with exit code 255 and a clear message.

### Connection loss

1. The daemon detects loss through SSH exiting or 3 missed pings 5 s apart.
2. Filesystem calls in flight wait up to `io_timeout` (default 30 s) for a reconnect, then fail with `EIO`. New calls fail at once with `ENOTCONN` while disconnected.
3. Each running `bridge-run` prints `bridge: connection to devbox lost` and exits 255. The agent hangs up its processes (see Agent internals).
4. The daemon reconnects with backoff from 1 s up to 30 s and remounts nothing: the mount stays in place throughout.

### Edge cases

| Case | Behavior |
| --- | --- |
| Pipeline such as `ls \| grep x` inside the mount | Each stage is routed on its own. Both run on the client and the data passes through the host. Running a whole pipeline remotely is `bridge exec devbox -- sh -c '...'` |
| Client script with `#!/usr/bin/env python3` | Gets a stub too. It runs on the client with the client’s Python |
| Client binary run with a host path argument | Remote, with a warning naming the path the client cannot see |
| `exec` of a file without execute permission | `EACCES` from the kernel, as locally |
| Client and host of different CPU types | No effect: client binaries always run on the client. Local routing uses host binaries |
| Command missing on the host for a Local decision | Exit 127 with `bridge: <cmd> not found on host` |
| File changed on the client while open on the host | Visible after the attribute timeout or the next open |
| Hard links | Shown with the client’s link count. `link` works within the mount only |
| Executing the stub’s own interpreter path under the mount | Refused, to stop loops: `bridge-run` rejects an executable that is itself `bridge-run` |

### Testing

- **Unit tests** in `bridge-route`: table tests for every rule field, the automatic policy and path classification. `proptest` checks that `to_client` and back is the identity for paths inside the mount.
- **Protocol tests:** encode and decode every message. Fuzz the frame decoder with `cargo-fuzz`.
- **Loopback integration tests:** run the agent as a local child process with a temporary folder as `remote_root`, so tests need no SSH. Cover file operations, exec with pipes and a PTY, signals, exit codes, large transfers and resume after a killed copy.
- **FUSE tests** on Linux CI with `/dev/fuse`: mount, run `pjdfstest` for POSIX behavior, execute a stubbed binary, and check that `cp` of a binary returns its real bytes.
- **Output tests:** run a script that writes interleaved stdout and stderr with delays, and check that the host receives each chunk within 50 ms of the write.

### Performance targets on a 1 Gbit/s LAN

| Measure | Target |
| --- | --- |
| Start of a trivial remote command (`true`), median | Under 30 ms |
| `stat` of a cached file | Under 0.1 ms |
| `stat` of an uncached file | One round trip plus 1 ms |
| Streamed transfer throughput | At least 90% of `scp` |
| Output delay, process write to host terminal | One round trip plus 5 ms |

## Implementation plan

The project is one Cargo workspace with three libraries and four binaries. Build it in seven milestones, each ending in something usable, starting with a spike that proves exec detection works.

### Repository layout

```
bridgefs/
  Cargo.toml              # workspace
  crates/
    bridge-proto/         # messages, framing, postcard codec
    bridge-route/         # rules, policy, path translation (no I/O)
    bridge-common/        # config loading, logging, socket paths
    bridged/              # agent binary (client)
    bridgefs/             # FUSE daemon binary (host)
    bridge-run/           # stub interpreter binary (host)
    bridge/               # CLI binary (host)
  shell/                  # bash, zsh, fish hooks embedded by shell-init
  tests/                  # loopback and FUSE integration tests
  fuzz/                   # cargo-fuzz targets for the frame decoder
```

### Crates

| Need | Crate |
| --- | --- |
| FUSE | `fuser` |
| Async runtime and processes | `tokio` |
| Serialization | `serde`, `postcard` |
| CLI | `clap` (derive) |
| Config | `toml`, `serde` |
| Glob matching | `globset` |
| Unix calls, PTY, signals, termios | `nix` |
| Signal handling in async code | `signal-hook-tokio` |
| Hashing | `blake3` |
| Errors | `thiserror` in libraries, `anyhow` in binaries |
| Logging | `tracing`, `tracing-subscriber` |
| Paths | `dirs`, `path-clean` |
| Tests | `proptest`, `tempfile`, `assert_cmd` |

### Milestones

1. **M0 Spike.** A minimal `fuser` filesystem that logs `open` flags and serves a stub on `__FMODE_EXEC` with direct I/O. Confirm on the target kernels that execs are detected and that `cp` still reads real bytes. Decide between `auto` and `stub-always` as the default.
2. **M1 Read-only mount.** Protocol, agent, `lookup`, `getattr`, `readdir`, `open`, `read`, `readlink` with symlink rewriting, excluded paths, `bridge mount` and `umount`.
3. **M2 Read-write mount.** All write operations, write buffering, close-to-open checks, `pjdfstest` in CI.
4. **M3 Remote exec.** Stubs, `bridge-run`, pipes and PTY, live output streaming, signals, resize, exit codes, flow control, `bridge exec`.
5. **M4 Routing.** `bridge-route`, config rules, automatic policy, path translation, `route explain`, `config check`.
6. **M5 Shell and transfer.** `shell-init` for bash, zsh and fish, the Transfer action, `bridge cp` with resume and progress.
7. **M6 Hardening.** Reconnect, `doctor`, `status`, `ps`, `logs`, `install-agent`, output logs, performance tuning against the targets.

After M3, Bridgefs already does the core job: browse the client and run its programs with live output. M4 to M6 make it convenient and robust.

### Open questions

- Is `__FMODE_EXEC` visible to FUSE on every kernel the project must support? M0 answers this.
- Should v2 add a reverse mount, so remote commands can read host paths through `/mnt/host` on the client?
- Should the agent keep processes alive across a reconnect so `bridge attach` can resume them?
- Should running a whole pipeline remotely be automatic when every stage would route Remote?
- Is macOS as a host (macFUSE) worth supporting later?
