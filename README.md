# restricted-exec

Runs a command with fewer rights: as another user, with access only to the files
and TCP ports you name, and without the system calls you block. It uses Landlock,
seccomp and capabilities, needs no configuration file, and replaces itself with
the command, so no extra process stays behind.

## Features

- **File system**: access only to named paths, separately for listing, reading, writing and executing (Landlock)
- **Checked paths**: a path is granted only if it belongs to a given user, or really is below a given directory
- **Network**: TCP connect and bind by port (Landlock)
- **Abstract UNIX sockets**: no connections to sockets outside the sandbox (Landlock)
- **System calls**: block single calls or predefined lists (seccomp)
- **Privileges**: switch to another user, drop capabilities, `no_new_privs` by default
- **Shared libraries**: find and allow what the command needs

## Requirements

- Linux with Landlock enabled (`landlock` in `/sys/kernel/security/lsm`). It came
  with kernel 5.13, and later kernels added more. Distributions may have
  backported it to older kernels.

  | Landlock ABI | Kernel | Needed for |
  | --- | --- | --- |
  | 1 | 5.13 | restricting files and directories |
  | 2 | 5.19 | moving and linking files between directories |
  | 3 | 6.2 | restricting truncation |
  | 4 | 6.7 | `--net-*` |
  | 5 | 6.10 | restricting `ioctl` on devices |
  | 6 | 6.12 | `--scope-abstract-unix-socket` |

  With an older ABI, what is missing is not enforced; see `--landlock-strict`.
- Seccomp support in the kernel, for `--seccomp-filter`
- Root, for `--user`. Everything else works as a normal user.

## Installation

Building needs Rust 1.88 or later and the development files of libseccomp
(`libseccomp-devel` or `libseccomp-dev`).

```bash
git clone https://github.com/r5r3/restricted-exec.git
cd restricted-exec
cargo build --release
sudo cp target/release/restricted-exec /usr/local/bin/
```

## Usage

```bash
restricted-exec [OPTIONS] -- COMMAND [ARGS]...
```

**Landlock is switched on by the options for paths, libraries and the network.**
Then *all* files are off limits except those you allow, also if you only gave a
network option. The command itself is always allowed, and so is the interpreter
of a script, but not the shared libraries: nearly every command needs
`--default-libs` or `--resolve-libs` too. Without any of these options, files and
network are not restricted.

Options that take a value can be repeated, except `--user` and `--log-level`.

### Files and directories

A rule for a directory covers everything beneath it. The path must exist, and
symbolic links are followed. Landlock only takes rights away: the usual file
permissions still apply.

| Option | Allows |
| --- | --- |
| `--list DIR` | listing directories, but not reading any file. `DIR` must be a directory. |
| `--ro PATH` | reading files and listing directories |
| `--rox PATH` | the same, and executing |
| `--rw PATH` | reading and listing, and writing, creating, renaming and deleting |
| `--rwx PATH` | the same as `--rw`, and executing |

Owner, mode and size of a file can be read everywhere, even without a rule:
Landlock does not restrict `stat`.

- `--owner UID:PATH`: grant `PATH` only if it belongs to `UID`. This adds a
  condition to a rule for the same path and grants nothing by itself. The owner is
  checked on the opened directory the rule is made from, so it cannot be swapped
  in between. If the owner is wrong, a warning is logged, this path is left out,
  and the command still runs.
- `--ro-beneath UID DIR SUB`: like `--ro` for `DIR/SUB`, but only if `DIR` belongs
  to `UID` and the directory found is really below `DIR`, whatever symbolic links
  were on the way. `SUB` itself may belong to anybody. Otherwise a warning is
  logged and nothing is granted.
- `--beneath-no-links`: with `--ro-beneath`, also refuse symbolic links between
  `DIR` and `SUB`.
- `--landlock-strict`: stop if the kernel cannot enforce everything that was
  asked for. Without it, this is only a warning and the command runs with a weaker
  sandbox. If Landlock is not available at all, the command never runs, with or
  without this option. **Recommended for production.**

### Shared libraries

- `--default-libs`: allow reading and executing in `/lib`, `/lib64`, `/usr/lib`,
  `/usr/lib64` and the same below `/usr/local`, and reading the configuration of
  the dynamic loader. The simple choice.
- `--resolve-libs`: allow only the libraries the command is linked to, as `ldd`
  shows them. Libraries and modules loaded later are not found, so this is not
  enough for Python, for example. **Only for commands you trust:** to find the
  libraries, the command is started once with `LD_TRACE_LOADED_OBJECTS=1`, before
  the sandbox is in place. A statically linked program ignores that variable and
  really runs.
- `--allow-nss`: allow reading what is needed to look up users, groups and hosts:
  files such as `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group`, `/etc/hosts` and
  `/etc/resolv.conf`, the caches of SSSD, and the `libnss_*` modules. The list
  includes `/etc/shadow`, which file permissions normally still protect.

### Network

Only TCP is restricted. UDP, and with it most DNS queries, is not.

- `--net-allow-port PORT`: allow connections to this port, and no others
- `--net-allow-bind PORT`: allow binding to this local port, and no others. Port 0
  stands for a port chosen by the kernel.
- `--net-deny-connect`: allow no connections, unless `--net-allow-port` is given too
- `--net-deny-bind`: allow no binding, unless `--net-allow-bind` is given too
- `--scope-abstract-unix-socket`: no connections to abstract UNIX sockets created
  outside the sandbox. Sockets with a path are not affected.

### User and privileges

- `--user USER`: run as this user, by name or UID, with their groups. The user must
  exist in the user database. Root is refused under any name. The switch happens
  first, so paths are looked up with the rights of that user. Environment
  variables such as `HOME` are not changed.
- `--drop-caps`: drop all capabilities. If run as root, this includes the bounding
  set, so the command cannot get them back.
- `--allow-new-privs`: let the command gain privileges through setuid programs or
  file capabilities, as `fusermount3` needs. By default `no_new_privs` prevents
  this. Ignored, with a warning, when Landlock is used.

### System calls

- `--seccomp-filter ITEM`: block a system call, or a list that starts with `@`.
  Blocked calls fail with `EPERM`. Names unknown on this system are skipped
  without a message, so check the spelling.
- `--seccomp-allow ITEM`: take a call or list out of the blocked ones again. For
  example, `--seccomp-filter @mount --seccomp-allow mount` blocks everything in
  `@mount` except `mount`.

| List | Blocks |
| --- | --- |
| `@default` | calls Docker blocks too: kernel modules, `mount`, `ptrace`, `bpf`, `reboot`, keyrings, setting the clock, and others |
| `@mount` | mounting and unmounting, including the newer calls such as `move_mount`, and `unshare` and `setns` |

In both lists, `clone` is only blocked if it creates a namespace. `clone3` is then
blocked altogether, because seccomp cannot see its flags. It fails with `ENOSYS`,
so that programs fall back to `clone`; starting threads and processes still works.
To allow it anyway, use `--seccomp-allow clone3`. In `@default`,
`personality` is only blocked for values other than 0.

### Logging

- `--log-level LEVEL`: `warn` (default), `info` or `debug`. The environment
  variable `RUST_LOG` takes precedence.

Messages go to standard output, before the command starts.

## Examples

```bash
# Write below /tmp and nowhere else
restricted-exec --default-libs --rw /tmp -- touch /tmp/file

# List everything below /scratch, but read no file there
restricted-exec --list /scratch --resolve-libs -- ls -l /scratch

# Run as another user
sudo restricted-exec --user nobody --drop-caps --default-libs --ro /etc -- ls /etc

# Python needs more than the libraries it is linked to
restricted-exec --default-libs -- /usr/bin/python3 -c "import sys; print(sys.version)"

# A server on port 8080 that may only connect to HTTPS
restricted-exec --default-libs --net-allow-bind 8080 --net-allow-port 443 -- ./my_server

# Block system calls for mounting, without restricting files
restricted-exec --seccomp-filter @mount -- bash

# For production: refuse to run with a weaker sandbox
restricted-exec --landlock-strict --default-libs --ro /srv/data -- ./my_server
```

## How it works

1. Look up the user and the command. A command without `/` is searched in `PATH`.
2. Switch to the user and drop capabilities.
3. Set `no_new_privs`.
4. Look up the paths and libraries, and switch on Landlock.
5. Switch on the seccomp filter.
6. Close all open files except standard input, output and error, and execute the
   command.

The exit code is that of the command. If a step fails, the command does not run
and the exit code is 1. Environment variables are passed on unchanged.

## Limitations

- The seccomp lists name what is blocked; everything else stays allowed.
- Landlock does not restrict everything: `stat`, `chmod`, `chown`, UDP and UNIX
  sockets with a path are examples.
- Memory, CPU time and the number of processes are not limited. Use cgroups or
  systemd for that.

This is one layer of protection. Combine it with file permissions and a separate
user, and test the options with your command before you rely on them.

## Tests

```bash
cargo test
```

## Related projects

- [Landrun](https://github.com/Zouuup/landrun): a similar tool that focuses on Landlock
- [Landlock](https://landlock.io/)
- [libseccomp](https://github.com/seccomp/libseccomp)
- [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html)

## License

Apache-2.0, see [LICENSE.txt](LICENSE.txt).
