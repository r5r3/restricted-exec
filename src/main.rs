use std::{
    collections::{BTreeMap, HashSet},
    ffi::{CStr, CString, OsString},
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use clap::{ArgAction, Parser};
use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, NetPort, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope, make_bitflags,
};
use libseccomp::{ScmpAction, ScmpArgCompare, ScmpCompareOp, ScmpFilterContext, ScmpSyscall};
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;

const DEFAULT_LIB_DIRS: [&str; 6] =
    ["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64"];
const LD_SO_PATHS: [&str; 3] = ["/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d"];

// Seccomp syscall lists.
// Use "@default" / "@mount" on the CLI to refer to these lists.
const SECCOMP_LIST_DEFAULT: &[&str] = &[
    // Docker “significant blocked syscalls” (docs list)
    "acct",
    "add_key",
    "bpf",
    "clock_adjtime",
    "clock_settime",
    "create_module",
    "delete_module",
    "finit_module",
    "get_kernel_syms",
    "get_mempolicy",
    "init_module",
    "ioperm",
    "iopl",
    "kcmp",
    "kexec_file_load",
    "kexec_load",
    "keyctl",
    "lookup_dcookie",
    "mbind",
    "mount",
    "move_pages",
    "nfsservctl",
    "open_by_handle_at",
    "perf_event_open",
    "pivot_root",
    "process_vm_readv",
    "process_vm_writev",
    "ptrace",
    "query_module",
    "quotactl",
    "reboot",
    "request_key",
    "set_mempolicy",
    "setns",
    "settimeofday",
    "stime",
    "swapon",
    "swapoff",
    "sysfs",
    "_sysctl",
    "umount",
    "umount2",
    "unshare",
    "uselib",
    "userfaultfd",
    "ustat",
    "vm86",
    "vm86old",
    // “Docker-like” special-cased rules (conditional deny, not unconditional):
    "clone",
    "personality",
];

// Mount-related syscalls (plus namespace helpers commonly used to mount).
const SECCOMP_LIST_MOUNT: &[&str] = &[
    "mount",
    "umount",
    "umount2",
    "pivot_root",
    // New mount API:
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "mount_setattr",
    // Namespace helpers relevant to mounting:
    "unshare",
    "setns",
    // If requested, we apply the *conditional* rule for namespace clone flags:
    "clone",
];

#[derive(clap::ValueEnum, Debug, Clone, Copy)]
enum LogLevel {
    Warn,
    Info,
    Debug,
}

#[derive(Parser, Debug)]
#[command(
    name = "restricted-exec",
    about = "Run a command as another user with a Landlock filesystem allowlist",
    trailing_var_arg = true
)]
struct Args {
    /// User name or numeric UID. If given, look up UID, GID, and supplemental groups and apply them.
    /// Refused for root, under whatever name: any account with uid 0.
    #[arg(long)]
    user: Option<String>,

    /// Read-only paths (repeatable).
    #[arg(long, value_name = "PATH", action = ArgAction::Append)]
    ro: Vec<PathBuf>,

    /// Listing-only directories (repeatable): the directories beneath each may
    /// be opened and listed, and no file there read, written or executed. An
    /// entry can still be stat'ed, which Landlock does not restrict. Each must be
    /// a directory.
    #[arg(long, value_name = "DIR", action = ArgAction::Append)]
    list: Vec<PathBuf>,

    /// Read + execute paths (repeatable).
    #[arg(long, value_name = "PATH", action = ArgAction::Append)]
    rox: Vec<PathBuf>,

    /// Read + write paths (repeatable).
    #[arg(long, value_name = "PATH", action = ArgAction::Append)]
    rw: Vec<PathBuf>,

    /// Read + write + execute paths (repeatable).
    #[arg(long, value_name = "PATH", action = ArgAction::Append)]
    rwx: Vec<PathBuf>,

    /// Require a path to be owned by a uid before it is granted (repeatable):
    /// `--owner UID:PATH`.
    ///
    /// The check is one `fstat` on the very descriptor the Landlock rule is
    /// built from, after every symbolic link on the way has been followed. So a
    /// directory that has since been replaced by a link to somebody else's is
    /// refused its rule — the caller granted the directory it checked, not
    /// whatever now stands in its place.
    ///
    /// A mismatch drops **that one path** and nothing else, logged at warn: the
    /// other paths were each granted on their own terms, and one of them
    /// changing underneath must not take them with it. A path named here with no
    /// rule of its own is a mistake in the call and is reported as one.
    #[arg(long, value_name = "UID:PATH", action = ArgAction::Append)]
    owner: Vec<String>,

    /// Read-only: a directory below another one (repeatable). `UID` must own
    /// `DIR`, as with `--owner`; `SUB` is a path below it and may belong to
    /// anybody.
    ///
    /// The rule is for the directory that is found, and only if it is below
    /// `DIR` once every symbolic link on the way has been followed. Otherwise,
    /// and if there is none, that is logged and nothing is granted.
    #[arg(long, value_names = ["UID", "DIR", "SUB"], num_args = 3, action = ArgAction::Append)]
    ro_beneath: Vec<OsString>,

    /// With `--ro-beneath`: no symbolic link between `DIR` and what is below it.
    #[arg(long)]
    beneath_no_links: bool,

    /// Add a small set of common runtime paths for dynamically linked executables.
    #[arg(long)]
    default_libs: bool,

    /// Resolve actually used shared libraries (ldd-style) and allowlist them explicitly.
    #[arg(long)]
    resolve_libs: bool,

    /// Allow common NSS config files in /etc and libnss_* modules (for username/group lookups).
    #[arg(long)]
    allow_nss: bool,

    /// Allow outgoing TCP connects to these destination ports (Landlock ABI v4+).
    /// Repeatable: --net-allow-port 443 --net-allow-port 22
    #[arg(long, value_name = "PORT", action = ArgAction::Append)]
    net_allow_port: Vec<u16>,

    /// Allow binding TCP sockets to these local ports (Landlock ABI v4+).
    /// Repeatable: --net-allow-bind 8080 --net-allow-bind 0
    /// Note: port 0 allows binding to the ephemeral range (ip_local_port_range).
    #[arg(long, value_name = "PORT", action = ArgAction::Append)]
    net_allow_bind: Vec<u16>,

    /// Deny all outgoing TCP connect() (Landlock). Equivalent to handling ConnectTcp with no allowed ports.
    #[arg(long)]
    net_deny_connect: bool,

    /// Deny all TCP bind() (Landlock). Equivalent to handling BindTcp with no allowed ports.
    #[arg(long)]
    net_deny_bind: bool,

    /// Scope abstract UNIX sockets: deny connecting to abstract UDS created outside this Landlock domain
    /// (Landlock ABI v6+).
    #[arg(long)]
    scope_abstract_unix_socket: bool,

    /// Drop Linux capabilities (bounding set + ambient + effective/permitted/inheritable).
    #[arg(long)]
    drop_caps: bool,

    /// Seccomp blocklist items: syscall names and/or list names prefixed with '@'.
    /// Examples: --seccomp-filter @default
    ///           --seccomp-filter @mount --seccomp-filter keyctl
    #[arg(long, value_name = "ITEM", action = ArgAction::Append)]
    seccomp_filter: Vec<String>,

    /// Seccomp allow items: remove entries from the effective blocklist.
    /// Accepts syscall names and/or list names prefixed with '@'.
    /// Example: --seccomp-allow mount --seccomp-allow @mount
    #[arg(long, value_name = "ITEM", action = ArgAction::Append)]
    seccomp_allow: Vec<String>,

    /// Allow the executed program to gain new privileges via exec (setuid/setgid/file caps).
    /// By default, restricted-exec sets no_new_privs=1, which will break helpers like fusermount3/sshfs.
    #[arg(long)]
    allow_new_privs: bool,

    /// Fail if the kernel cannot fully enforce the requested Landlock ruleset.
    /// Without this flag a `PartiallyEnforced` status (e.g. on a kernel missing
    /// some of the ABI features used in the policy) is logged at warn level and
    /// execution continues, silently weakening the sandbox. With this flag the
    /// launcher exits non-zero in that case. Recommended for production.
    #[arg(long)]
    landlock_strict: bool,

    /// Log level for restricted-exec (warn, info, debug). Can still be overridden by RUST_LOG.
    #[arg(long, value_enum, default_value_t = LogLevel::Warn)]
    log_level: LogLevel,

    /// Command to execute (use `--` to separate it from launcher options).
    #[arg(value_name = "CMD", required = true)]
    cmd: Vec<OsString>,
}

#[derive(Debug)]
struct UserInfo {
    name:   CString,
    uid:    libc::uid_t,
    gid:    libc::gid_t,
    groups: Vec<libc::gid_t>,
}

fn init_tracing(level: LogLevel) {
    let default_level = match level {
        LogLevel::Warn => "warn",
        LogLevel::Info => "info",
        LogLevel::Debug => "debug",
    };

    // Prefer RUST_LOG if set; otherwise use --log-level.
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    tracing_subscriber::fmt().with_env_filter(filter).with_target(false).init();
}

fn landlock_requested(args: &Args) -> bool {
    // Only enable Landlock if the user provided any path restriction inputs.
    // (If you later add more allowlist-related flags, include them here.)
    !args.ro.is_empty()
        || !args.list.is_empty()
        || !args.ro_beneath.is_empty()
        || !args.rox.is_empty()
        || !args.rw.is_empty()
        || !args.rwx.is_empty()
        || args.default_libs
        || args.resolve_libs
        || args.allow_nss
        || !args.net_allow_port.is_empty()
        || !args.net_allow_bind.is_empty()
        || args.net_deny_connect
        || args.net_deny_bind
        || args.scope_abstract_unix_socket
}

fn main() {
    let args = Args::parse();
    init_tracing(args.log_level);

    if let Err(e) = run(args) {
        // Print the full anyhow chain in one log record.
        error!("restricted-exec failed:");
        error!(error = %format!("{:#}", e));
        std::process::exit(1);
    }
}

fn run(args: Args) -> Result<()> {
    // Resolve --user (do NSS lookups before Landlock is enforced).
    let user_info = match &args.user {
        Some(u) => Some(resolve_user(u).context("failed to resolve --user")?),
        None => None,
    };

    // Resolve the command path (and rewrite argv[0] to an absolute/canonical path when possible).
    let (cmd_path, cmd_argv) = resolve_command(&args.cmd)
        .with_context(|| format!("failed to resolve command {:?}", args.cmd.get(0)))?;

    debug!(cmd = %cmd_path.display(), argc = cmd_argv.len(), "resolved command");

    let do_landlock = landlock_requested(&args);
    if !do_landlock && !args.owner.is_empty() {
        // `--owner` qualifies a rule; on its own it grants and checks nothing.
        warn!("--owner was given with no path rule to qualify, and Landlock is not enabled");
    }

    // --- Privilege drop (early) ---
    //
    // Drop privileges BEFORE path canonicalization / Landlock setup so that
    // add_allow_path (and library resolution under --resolve-libs) runs under
    // the target uid. This is required when allow-listed paths live on a
    // filesystem that squashes root (e.g. Lustre with root_squash).
    //
    // Capability handling depends on whether --user was given:
    //   * with --user: drop the bounding set first (needs CAP_SETPCAP), then
    //     drop_privileges. The uid transition automatically clears the
    //     effective/permitted/inheritable/ambient sets.
    //   * without --user: keep the original drop_caps() (full clear) — there
    //     is no uid transition to do the work for us.
    if let Some(info_u) = user_info.as_ref() {
        if args.drop_caps {
            info!("dropping bounding-set capabilities (before user switch)");
            drop_bounding_set().context("failed to drop bounding-set capabilities")?;
        }
        info!(uid = info_u.uid, gid = info_u.gid, "dropping privileges");
        drop_privileges(info_u).context("failed to drop privileges")?;
    } else if args.drop_caps {
        info!("dropping capabilities");
        drop_caps().context("failed to drop capabilities")?;
    }

    // no_new_privs must be set BEFORE Landlock enforcement / seccomp when we
    // are unprivileged (both require CAP_SYS_ADMIN or no_new_privs=1).
    if args.allow_new_privs && !do_landlock {
        info!(
            "--allow-new-privs set: not setting no_new_privs; setuid/filecaps may work inside the child"
        );
    } else {
        if args.allow_new_privs {
            warn!("--allow-new-privs ignored, because landlock is used!");
        } else {
            info!("setting no_new_privs");
        }
        set_no_new_privs().context("failed to set no_new_privs")?;
    }

    if do_landlock {
        // Choose an ABI "ceiling".
        let abi = ABI::V6;

        let access_ro: BitFlags<AccessFs> = make_bitflags!(AccessFs::{ ReadFile | ReadDir });
        let access_rox: BitFlags<AccessFs> = access_ro | AccessFs::Execute;
        let access_rw: BitFlags<AccessFs> = access_ro | AccessFs::from_write(abi);
        let access_rwx: BitFlags<AccessFs> = access_rw | AccessFs::Execute;

        // list of all allowed paths
        let mut allow: BTreeMap<PathBuf, BitFlags<AccessFs>> = BTreeMap::new();

        // User-specified rules must exist.
        for p in args.ro.clone() {
            add_allow_path(&mut allow, p, access_ro, true)?;
        }
        for p in args.list.clone() {
            add_list_path(&mut allow, p)?;
        }
        for p in args.rox.clone() {
            add_allow_path(&mut allow, p, access_rox, true)?;
        }
        for p in args.rw.clone() {
            add_allow_path(&mut allow, p, access_rw, true)?;
        }
        for p in args.rwx.clone() {
            add_allow_path(&mut allow, p, access_rwx, true)?;
        }

        // Always allow executing the command itself.
        add_allow_path(
            &mut allow,
            cmd_path.clone(),
            make_bitflags!(AccessFs::{ Execute | ReadFile }),
            true,
        )?;

        // If it's a script with #! shebang, allow executing the interpreter too.
        if let Some(interp) = shebang_interpreter(&cmd_path)? {
            add_allow_path(
                &mut allow,
                interp,
                make_bitflags!(AccessFs::{ Execute | ReadFile }),
                true,
            )?;
        }

        if args.default_libs {
            for p in DEFAULT_LIB_DIRS {
                add_allow_path(&mut allow, PathBuf::from(p), access_rox, false)?;
            }
            for p in LD_SO_PATHS {
                add_allow_path(&mut allow, PathBuf::from(p), access_ro, false)?;
            }
        }

        if args.resolve_libs {
            let (trace_prog, trace_argv) = build_trace_command(&cmd_path, &cmd_argv)?;

            if let Some(interp) = elf_interpreter(&trace_prog)? {
                add_allow_path(
                    &mut allow,
                    interp,
                    make_bitflags!(AccessFs::{ Execute | ReadFile }),
                    true,
                )?;
            }

            let used = resolve_used_shared_objects(&trace_prog, &trace_argv)
                .context("failed to resolve used shared libraries")?;

            for p in LD_SO_PATHS {
                add_allow_path(&mut allow, PathBuf::from(p), access_ro, false)?;
            }
            for so in used {
                add_allow_path(&mut allow, so, make_bitflags!(AccessFs::{ ReadFile }), true)?;
            }
        }

        if args.allow_nss {
            add_allow_nss(&mut allow, access_ro).context("failed to add NSS allowlist")?;
        }

        // The paths whose owner is rechecked as the ruleset is built (§7.3 of
        // the self-service bucket design): a registration proved who owned a
        // directory once, and the document then outlives the filesystem state it
        // described, so the proof is repeated every time a worker starts.
        // Resolved after the privilege drop, like every other path here.
        let owners = owner_map(&args.owner).context("failed to read --owner")?;
        for path in owners.keys() {
            if !allow.contains_key(path) {
                warn!(
                    path = %path.display(),
                    "--owner names a path no rule grants; nothing here checks it"
                );
            }
        }

        let mut beneath = Vec::new();
        for spec in args.ro_beneath.chunks_exact(3) {
            beneath.extend(open_beneath(spec, args.beneath_no_links)?);
        }

        if matches!(args.log_level, LogLevel::Debug) {
            debug_dump_allowlist(&allow);
        }

        // Enforce Landlock *only* when requested.
        tracing::info!(
            entries = allow.len(),
            owner_checked = owners.len(),
            connect_ports = args.net_allow_port.len(),
            bind_ports = args.net_allow_bind.len(),
            deny_connect = args.net_deny_connect,
            deny_bind = args.net_deny_bind,
            scope_abstract_unix_socket = args.scope_abstract_unix_socket,
            "enforcing Landlock ruleset"
        );
        let status = enforce_landlock(
            abi,
            &allow,
            &owners,
            beneath.into_iter().map(|dir| PathBeneath::new(dir, access_ro)).collect(),
            &args.net_allow_port,
            &args.net_allow_bind,
            args.net_deny_connect,
            args.net_deny_bind,
            args.scope_abstract_unix_socket,
        )
        .context("failed to enforce Landlock")?;
        match status.ruleset {
            RulesetStatus::FullyEnforced => tracing::info!("Landlock fully enforced"),
            RulesetStatus::PartiallyEnforced => {
                if args.landlock_strict {
                    bail!(
                        "Landlock only partially enforced and --landlock-strict was given: {:?}",
                        status
                    );
                }
                tracing::warn!(?status, "Landlock partially enforced");
            }
            RulesetStatus::NotEnforced => {
                bail!("Landlock is not enforced on this system: {:?}", status)
            }
        }
    } else {
        tracing::info!("Landlock disabled (no path restriction arguments provided)");
    }

    if !args.seccomp_filter.is_empty() {
        install_seccomp_from_lists_and_names(&args.seccomp_filter, &args.seccomp_allow)
            .context("failed to install seccomp filter")?;
    }

    // Exec the target.
    info!(cmd = %cmd_path.display(), "exec");
    close_fds_before_exec().context("failed to close inherited fds")?;
    execv(&cmd_path, &cmd_argv)
}

fn build_trace_command(cmd_path: &Path, cmd_argv: &[OsString]) -> Result<(PathBuf, Vec<OsString>)> {
    // If cmd is a script with shebang, the kernel actually executes the interpreter.
    // To match runtime behavior, trace the interpreter with argv = [interp, script, args...].
    if let Some(interp) = shebang_interpreter(cmd_path)? {
        let mut argv: Vec<OsString> = Vec::with_capacity(cmd_argv.len() + 1);
        argv.push(interp.as_os_str().to_os_string()); // argv[0] = interpreter
        argv.push(cmd_path.as_os_str().to_os_string()); // argv[1] = script path
        argv.extend_from_slice(&cmd_argv[1..]); // rest
        Ok((interp, argv))
    } else {
        Ok((cmd_path.to_path_buf(), cmd_argv.to_vec()))
    }
}

fn elf_interpreter(path: &Path) -> Result<Option<PathBuf>> {
    use std::fs;

    use goblin::elf::Elf;

    let data = fs::read(path)?;
    match Elf::parse(&data) {
        Ok(elf) => Ok(elf.interpreter.map(PathBuf::from)),
        Err(_) => Ok(None), // not an ELF (might be script), ignore
    }
}

fn resolve_used_shared_objects(prog: &Path, argv: &[OsString]) -> Result<Vec<PathBuf>> {
    // This is essentially what ldd does: run the dynamic loader in trace mode.
    // Safe enough here because you only run trusted executables.
    let mut cmd = std::process::Command::new(prog);
    cmd.args(&argv[1..]);
    cmd.env("LD_TRACE_LOADED_OBJECTS", "1");

    let out = cmd
        .output()
        .with_context(|| format!("failed to execute trace for {}", prog.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "library trace failed (exit {}):\nstdout:\n{}\nstderr:\n{}",
            out.status,
            stdout,
            stderr
        );
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    let text = {
        let mut t = String::new();
        t.push_str(&String::from_utf8_lossy(&out.stdout));
        t.push('\n');
        t.push_str(&String::from_utf8_lossy(&out.stderr));
        t
    };

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        // Common ldd/trace formats:
        //   libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x...)
        //   /lib64/ld-linux-x86-64.so.2 (0x...)
        //   linux-vdso.so.1 (0x...)   [ignore: not a real filesystem path]
        if let Some(idx) = line.find("=>") {
            let rhs = line[idx + 2..].trim();
            if rhs.starts_with("not found") {
                continue;
            }
            // Take the first whitespace-delimited token after =>
            if let Some(tok) = rhs.split_whitespace().next() {
                if tok.starts_with('/') {
                    paths.push(PathBuf::from(tok));
                }
            }
        } else {
            // Take the first token; if it’s an absolute path, keep it.
            if let Some(tok) = line.split_whitespace().next() {
                if tok.starts_with('/') {
                    paths.push(PathBuf::from(tok));
                }
            }
        }
    }

    // Canonicalize + dedup (best effort).
    let mut canon: Vec<PathBuf> = Vec::new();
    for p in paths {
        let p = std::fs::canonicalize(&p).unwrap_or(p);
        if std::fs::metadata(&p).is_ok() {
            canon.push(p);
        }
    }
    canon.sort();
    canon.dedup();
    Ok(canon)
}

fn merge_allow(
    map: &mut BTreeMap<PathBuf, BitFlags<AccessFs>>,
    path: PathBuf,
    access: BitFlags<AccessFs>,
) {
    map.entry(path).and_modify(|a| *a |= access).or_insert(access);
}

// Lexical normalization for paths that might not exist (does not resolve symlinks).
fn clean_path(p: &Path) -> PathBuf {
    use std::path::{Component, PathBuf};

    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                // Pop only if possible; for absolute paths this is safe
                // (won't go above root).
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn normalize_path(p: &Path) -> PathBuf {
    // If it exists, canonicalize (removes symlinks, ., .., etc.)
    // Otherwise, do a lexical cleanup.
    if std::fs::metadata(p).is_ok() {
        std::fs::canonicalize(p).unwrap_or_else(|_| clean_path(p))
    } else {
        clean_path(p)
    }
}

/// `--owner UID:PATH` as a map from the path a rule is keyed by to the uid that
/// path must belong to.
///
/// Keyed with [`normalize_path`], exactly as the allow-list is, so the two meet:
/// a path and a link to it are one entry, and a directory replaced by a link is
/// keyed by what the link leads to — which is also what the kernel would
/// enforce on, and what the check then refuses.
fn owner_map(specs: &[String]) -> Result<BTreeMap<PathBuf, u32>> {
    let mut out: BTreeMap<PathBuf, u32> = BTreeMap::new();
    for spec in specs {
        let (uid, path) = spec
            .split_once(':')
            .ok_or_else(|| anyhow!("--owner {spec:?} is not UID:PATH"))?;
        let parsed: u32 =
            uid.parse().with_context(|| format!("--owner {spec:?}: {uid:?} is not a uid"))?;
        if path.is_empty() {
            bail!("--owner {spec:?} names no path");
        }
        let path = normalize_path(Path::new(path));
        if let Some(previous) = out.insert(path.clone(), parsed)
            && previous != parsed
        {
            bail!("--owner names {} as both uid {previous} and uid {parsed}", path.display());
        }
    }
    Ok(out)
}

fn add_allow_path(
    map: &mut BTreeMap<PathBuf, BitFlags<AccessFs>>,
    path: PathBuf,
    access: BitFlags<AccessFs>,
    must_exist: bool,
) -> Result<()> {
    if must_exist {
        std::fs::metadata(&path)
            .with_context(|| format!("path does not exist: {}", path.display()))?;
    } else if std::fs::metadata(&path).is_err() {
        debug!(path = %path.display(), "optional allow-path missing; skipping");
        return Ok(());
    }

    let p = normalize_path(&path);
    // Add the path itself (merged).
    merge_allow(map, p, access);
    Ok(())
}

/// What `--list` grants: opening and listing directories, and nothing that
/// reads, writes or executes a file.
fn access_list() -> BitFlags<AccessFs> {
    make_bitflags!(AccessFs::{ ReadDir })
}

/// A `--list` directory. Anything else is refused here: listing means nothing on
/// a file, and one would otherwise fail only when its rule is built, as a rule
/// with no rights.
fn add_list_path(map: &mut BTreeMap<PathBuf, BitFlags<AccessFs>>, path: PathBuf) -> Result<()> {
    let meta = std::fs::metadata(&path)
        .with_context(|| format!("path does not exist: {}", path.display()))?;
    if !meta.is_dir() {
        bail!("--list needs a directory, and {} is not one", path.display());
    }
    add_allow_path(map, path, access_list(), true)
}

fn add_allow_nss(
    allow: &mut BTreeMap<PathBuf, BitFlags<AccessFs>>,
    access_ro: BitFlags<AccessFs>,
) -> Result<()> {
    // Common NSS-related configuration / databases (best-effort: some may not exist).
    // This covers typical user/group lookups and also common network-related NSS lookups.
    const ETC_FILES: &[&str] = &[
        "/etc/nsswitch.conf",
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/host.conf",
        "/etc/services",
        "/etc/protocols",
        "/etc/networks",
    ];

    for p in ETC_FILES {
        add_allow_path(allow, PathBuf::from(p), access_ro, false)?;
    }

    // SSSD client-side caches / IPC.
    // - /var/lib/sss/mc/*: fast memcache files used by libnss_sss unless disabled via
    //   SSS_NSS_USE_MEMCACHE=NO.
    // - /var/lib/sss/pipes/*: responder sockets ("pipes") used for NSS queries.
    for p in ["/var/lib/sss/mc/passwd", "/var/lib/sss/mc/group", "/var/lib/sss/pipes/nss"] {
        add_allow_path(allow, PathBuf::from(p), access_ro, false)?;
    }

    // NSS modules are typically loaded via dlopen() (not necessarily present in ldd output),
    // so we add any libnss_* found in common library directories.
    const LIB_DIRS: &[&str] = &[
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
    ];

    // libs only need to be readable (no Execute required for .so).
    let ro_file = make_bitflags!(AccessFs::{ ReadFile });

    for d in LIB_DIRS {
        let dir = Path::new(d);
        let Ok(rd) = std::fs::read_dir(dir) else { continue };

        for entry in rd.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };

            // Match libnss_*.so*
            if name.starts_with("libnss_") && name.contains(".so") {
                // entry exists, so must_exist=true is fine.
                add_allow_path(allow, path, ro_file, true)?;
            }
        }
    }

    Ok(())
}

fn fstat(fd: BorrowedFd) -> io::Result<libc::stat64> {
    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat64(fd.as_raw_fd(), &mut st) };
    if rc == 0 { Ok(st) } else { Err(io::Error::last_os_error()) }
}

fn debug_dump_allowlist(allow: &BTreeMap<PathBuf, BitFlags<AccessFs>>) {
    debug!(entries = allow.len(), "allowed paths");
    for (p, a) in allow.iter() {
        debug!(access = ?a, path = %p.display());
    }
}

fn enforce_landlock(
    abi: ABI,
    allow_fs: &BTreeMap<PathBuf, BitFlags<AccessFs>>,
    owners: &BTreeMap<PathBuf, u32>,
    beneath: Vec<PathBeneath<OwnedFd>>,
    allow_connect_tcp_ports: &[u16],
    allow_bind_tcp_ports: &[u16],
    deny_connect: bool,
    deny_bind: bool,
    scope_abstract_unix_socket: bool,
) -> Result<landlock::RestrictionStatus> {
    let mut ruleset = Ruleset::default();

    // --- FS handled rights (deny-by-default for handled rights) ---
    if !allow_fs.is_empty() {
        let handled_fs = AccessFs::from_all(abi);
        ruleset = ruleset.handle_access(handled_fs).context("handle_access(fs) failed")?;
    }

    // --- Network handled rights (TCP only, by port) ---
    // “deny all connect/bind” is: handle the right, add no allow rules.
    if deny_connect
        || deny_bind
        || !allow_connect_tcp_ports.is_empty()
        || !allow_bind_tcp_ports.is_empty()
    {
        let mut handled_net = BitFlags::<AccessNet>::EMPTY;

        if deny_connect || !allow_connect_tcp_ports.is_empty() {
            debug!("handling TCP connect");
            handled_net |= AccessNet::ConnectTcp;
        }
        if deny_bind || !allow_bind_tcp_ports.is_empty() {
            debug!("handling TCP bind");
            handled_net |= AccessNet::BindTcp;
        }

        ruleset = ruleset.handle_access(handled_net).context("handle_access(net) failed")?;
    }

    // --- IPC scoping: abstract UNIX sockets ---
    if scope_abstract_unix_socket {
        debug!("scoping abstract unix sockets");
        ruleset = ruleset
            .scope(Scope::AbstractUnixSocket)
            .context("scope(AbstractUnixSocket) failed")?;
    }

    let mut created = ruleset.create().context("ruleset create failed")?;

    // FS allow rules
    if !allow_fs.is_empty() {
        for (p, a) in allow_fs.iter() {
            let rule = build_path_rule(p, *a, abi, owners.get(p).copied())
                .with_context(|| format!("failed to build rule for {}", p.display()))?;
            // `None` is a path whose owner check failed: dropped, with the
            // warning already logged, and the rest of the ruleset unaffected.
            if let Some(rule) = rule {
                created = created.add_rule(rule)?;
            }
        }
    }

    for rule in beneath {
        created = created.add_rule(rule)?;
    }

    // TCP connect allow rules
    for port in allow_connect_tcp_ports {
        debug!("allowing TCP connect to port {port}");
        created = created.add_rule(NetPort::new(*port, AccessNet::ConnectTcp))?;
    }

    // TCP bind allow rules
    for port in allow_bind_tcp_ports {
        debug!("allowing TCP bind to port {port}");
        created = created.add_rule(NetPort::new(*port, AccessNet::BindTcp))?;
    }

    let status = created.restrict_self().context("restrict_self failed")?;
    Ok(status)
}

/// What `--ro-beneath UID DIR SUB` grants, open: `None`, with a warning, if
/// `DIR` is not `UID`'s or `SUB` does not lead to a directory below it.
fn open_beneath(spec: &[OsString], no_links: bool) -> Result<Option<OwnedFd>> {
    let [uid, dir, sub] = spec else { bail!("--ro-beneath takes UID DIR SUB") };
    let uid: u32 = uid
        .to_str()
        .and_then(|uid| uid.parse().ok())
        .ok_or_else(|| anyhow!("--ro-beneath: {uid:?} is not a uid"))?;
    let (dir, sub) = (Path::new(dir), Path::new(sub));
    if !sub.components().all(|c| matches!(c, std::path::Component::Normal(_))) {
        bail!("--ro-beneath: {} is not a path below a directory", sub.display());
    }

    let open = |path: &Path| -> Result<(OwnedFd, PathBuf)> {
        use std::os::unix::fs::OpenOptionsExt;
        let fd: OwnedFd = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("cannot open {}", path.display()))?
            .into();
        // Of what was opened, whatever the path leads to by now.
        let place = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
        Ok((fd, place))
    };
    let found = open(dir).and_then(|(top, place)| {
        let owner = fstat(top.as_fd())?.st_uid;
        if owner != uid {
            bail!("it is owned by uid {owner}");
        }
        let (fd, found) = open(&dir.join(sub))?;
        if !found.starts_with(&place) {
            bail!("it leads to {}, which is elsewhere", found.display());
        }
        if no_links && found != place.join(sub) {
            bail!("there is a symbolic link on the way");
        }
        Ok(fd)
    });
    match found {
        Ok(fd) => Ok(Some(fd)),
        Err(e) => {
            warn!(
                dir = %dir.display(),
                sub = %sub.display(),
                required_uid = uid,
                error = %format!("{e:#}"),
                "not granting a directory below another one"
            );
            Ok(None)
        }
    }
}

/// The rule for one path, or `None` when `owner` says the path is no longer the
/// one the caller meant to grant.
///
/// Everything here is decided on **one descriptor**: `PathFd` opens the path
/// once (`O_PATH | O_CLOEXEC`), that descriptor answers whether this is a
/// directory and who owns it, and the same descriptor becomes the rule. A path
/// re-resolved between the check and the rule would be the race the check exists
/// to close.
fn build_path_rule(
    path: &Path,
    access: BitFlags<AccessFs>,
    abi: ABI,
    owner: Option<u32>,
) -> Result<Option<PathBeneath<PathFd>>> {
    // PathFd opens with O_PATH | O_CLOEXEC.
    let fd = PathFd::new(path)?;
    let st = fstat(fd.as_fd()).with_context(|| format!("fstat {}", path.display()))?;

    if let Some(owner) = owner
        && st.st_uid != owner
    {
        // Not an error: the other paths stand, and the caller is told which one
        // went and why. The attack this refuses is re-export — a registered
        // directory swapped for a link to somebody else's, whose target the
        // kernel would otherwise happily build the rule on.
        warn!(
            path = %path.display(),
            required_uid = owner,
            uid = st.st_uid,
            "path is not owned by the uid its rule requires; dropping it from the ruleset"
        );
        return Ok(None);
    }

    // If the path is not a directory, keep only file-legal rights.
    // AccessFs::from_file() is designed exactly for this.
    let mut allowed = access;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
        allowed &= AccessFs::from_file(abi);
    }

    if allowed.is_empty() {
        bail!("no applicable Landlock rights for {}", path.display());
    }

    Ok(Some(PathBeneath::new(fd, allowed)))
}

fn resolve_command(cmd: &[OsString]) -> Result<(PathBuf, Vec<OsString>)> {
    let arg0 = cmd.get(0).ok_or_else(|| anyhow!("missing command"))?.clone();

    let has_slash = arg0.as_os_str().as_bytes().contains(&b'/');
    let resolved = if has_slash {
        let p = PathBuf::from(&arg0);
        // Canonicalize when possible (absolute, resolves symlinks).
        std::fs::canonicalize(&p).unwrap_or(p)
    } else {
        which_in_path(&arg0)?
    };

    let mut argv = cmd.to_vec();
    argv[0] = resolved.as_os_str().to_os_string();
    Ok((resolved, argv))
}

fn which_in_path(cmd: &OsString) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let path = std::env::var_os("PATH").ok_or_else(|| anyhow!("PATH is not set"))?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(cmd);
        if let Ok(md) = std::fs::metadata(&cand) {
            if md.is_file() && (md.permissions().mode() & 0o111) != 0 {
                return Ok(std::fs::canonicalize(&cand).unwrap_or(cand));
            }
        }
    }
    bail!("command {:?} not found in PATH", cmd)
}

fn shebang_interpreter(path: &Path) -> Result<Option<PathBuf>> {
    use std::io::Read;

    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };

    let mut buf = [0u8; 4096];
    let n = f.read(&mut buf).unwrap_or(0);
    if n < 2 || &buf[..2] != b"#!" {
        return Ok(None);
    }

    let line_end = buf[..n].iter().position(|&b| b == b'\n').unwrap_or(n);

    let mut line = &buf[2..line_end];
    while !line.is_empty() && line[0].is_ascii_whitespace() {
        line = &line[1..];
    }
    if line.is_empty() {
        return Ok(None);
    }

    let interp = line.split(|b| b.is_ascii_whitespace()).next().unwrap_or(&[]);
    if interp.is_empty() {
        return Ok(None);
    }

    let interp_os = OsString::from_vec(interp.to_vec());
    let interp_path = PathBuf::from(interp_os);
    if interp_path.is_absolute() { Ok(Some(interp_path)) } else { Ok(None) }
}

fn resolve_user(spec: &str) -> Result<UserInfo> {
    let (name, uid, gid) = if let Ok(uid) = spec.parse::<libc::uid_t>() {
        let (name, gid) = passwd_by_uid(uid)?;
        (name, uid, gid)
    } else {
        let name = CString::new(spec).context("username contains NUL byte")?;
        let (uid, gid) = passwd_by_name(&name)?;
        (name, uid, gid)
    };
    // The uid that was found, not the name: `0` and a second name of root's
    // are root as well.
    check_target_ids(uid, gid).with_context(|| format!("refusing --user {spec:?}"))?;

    // Require root if we want to change identity to someone else.
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        bail!("--user requires running as root (current euid = {})", euid);
    }

    let groups = supplementary_groups(&name, gid)?;
    Ok(UserInfo { name, uid, gid, groups })
}

/// Whether `--user` may switch to these ids: only if the command then no longer
/// runs as root.
fn check_target_ids(uid: libc::uid_t, gid: libc::gid_t) -> Result<()> {
    if uid == 0 {
        bail!("uid 0 is root, and --user is there to drop root's privileges");
    }
    // setresuid(2) and setresgid(2) take -1 as "leave unchanged", and succeed.
    if uid == libc::uid_t::MAX || gid == libc::gid_t::MAX {
        bail!("uid {uid}, gid {gid}: the ID -1 would leave root's in place");
    }
    Ok(())
}

fn pw_buf_size() -> usize {
    // Fallback if sysconf returns indeterminate.
    let n = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    if n <= 0 { 16384 } else { n as usize }
}

fn passwd_by_name(name: &CString) -> Result<(libc::uid_t, libc::gid_t)> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; pw_buf_size()];

    let rc = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        )
    };

    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc)).context("getpwnam_r failed");
    }
    if result.is_null() {
        bail!("no such user: {:?}", name);
    }

    Ok((pwd.pw_uid, pwd.pw_gid))
}

fn passwd_by_uid(uid: libc::uid_t) -> Result<(CString, libc::gid_t)> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; pw_buf_size()];

    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        )
    };

    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc)).context("getpwuid_r failed");
    }
    if result.is_null() {
        bail!("no passwd entry for uid {}", uid);
    }

    let pw_name = unsafe { CStr::from_ptr(pwd.pw_name) };
    let name = CString::new(pw_name.to_bytes()).context("pw_name contains NUL?")?;
    Ok((name, pwd.pw_gid))
}

fn supplementary_groups(user: &CString, primary_gid: libc::gid_t) -> Result<Vec<libc::gid_t>> {
    // Start with a reasonable buffer and grow if needed. (getgrouplist returns -1 if too small.)
    let mut ngroups: libc::c_int = 16;
    let mut groups: Vec<libc::gid_t> = vec![0; ngroups as usize];

    loop {
        let mut n = ngroups;
        let rc =
            unsafe { libc::getgrouplist(user.as_ptr(), primary_gid, groups.as_mut_ptr(), &mut n) };

        if rc >= 0 {
            groups.truncate(n as usize);
            groups.sort_unstable();
            groups.dedup();
            return Ok(groups);
        }

        if n <= 0 {
            bail!("getgrouplist failed for user {:?}", user);
        }

        ngroups = n;
        groups.resize(ngroups as usize, 0);
    }
}

fn drop_privileges(info_u: &UserInfo) -> Result<()> {
    // log user info
    let name = info_u.name.to_string_lossy();
    debug!(
        name = %name,
        uid = info_u.uid,
        gid = info_u.gid,
        groups = ?info_u.groups,
        "dropping to user"
    );

    // Set group memberships.
    let rc = unsafe { libc::setgroups(info_u.groups.len(), info_u.groups.as_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("setgroups failed");
    }

    // Set real/effective/saved IDs to prevent regaining privilege.
    if unsafe { libc::setresgid(info_u.gid, info_u.gid, info_u.gid) } != 0 {
        return Err(std::io::Error::last_os_error()).context("setresgid failed");
    }
    if unsafe { libc::setresuid(info_u.uid, info_u.uid, info_u.uid) } != 0 {
        return Err(std::io::Error::last_os_error()).context("setresuid failed");
    }

    Ok(())
}

fn close_fds_before_exec() -> Result<()> {
    let first: libc::c_uint = 3;
    let last: libc::c_uint = !0u32;

    // Prefer unshare optimization if supported by the kernel.
    let flags_unshare: libc::c_uint = libc::CLOSE_RANGE_UNSHARE as libc::c_uint;

    // Call the syscall directly to avoid requiring glibc >= 2.34.
    let rc = unsafe { libc::syscall(libc::SYS_close_range, first, last, flags_unshare) };
    if rc == 0 {
        return Ok(());
    }

    let e = std::io::Error::last_os_error();

    // ENOSYS: kernel too old (close_range syscall missing)
    // EINVAL: syscall exists but flags not supported (e.g. CLOSE_RANGE_UNSHARE not understood)
    if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) {
        // If only the flag was the problem, try again with flags=0.
        if e.raw_os_error() == Some(libc::EINVAL) {
            let rc2 = unsafe { libc::syscall(libc::SYS_close_range, first, last, 0) };
            if rc2 == 0 {
                return Ok(());
            }
        }

        // Fallback: brute-force close from 3..RLIMIT_NOFILE
        let mut lim: libc::rlimit = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
            return Err(std::io::Error::last_os_error()).context("getrlimit(RLIMIT_NOFILE) failed");
        }

        let max_fd =
            if lim.rlim_cur == libc::RLIM_INFINITY { 1_048_576u64 } else { lim.rlim_cur as u64 };

        for fd in 3..(max_fd as libc::c_int) {
            unsafe { libc::close(fd) };
        }
        return Ok(());
    }

    Err(e).context("close_range syscall failed")
}

fn execv(cmd: &Path, argv: &[OsString]) -> Result<()> {
    let cmd_c = CString::new(cmd.as_os_str().as_bytes())
        .with_context(|| format!("command path contains NUL: {}", cmd.display()))?;

    let mut c_argv: Vec<CString> = Vec::with_capacity(argv.len());
    for a in argv {
        let c = CString::new(a.as_os_str().as_bytes()).context("argument contains NUL byte")?;
        c_argv.push(c);
    }

    let mut ptrs: Vec<*const libc::c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    unsafe { libc::execv(cmd_c.as_ptr(), ptrs.as_ptr()) };

    Err(std::io::Error::last_os_error()).context("execv failed")
}

fn set_no_new_privs() -> Result<()> {
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("prctl(PR_SET_NO_NEW_PRIVS) failed");
    }
    Ok(())
}

fn read_last_cap() -> u32 {
    // Kernel exposes last capability index here.
    // If not readable, fall back to a conservative value.
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(63)
}

fn have_cap_in_effective(cap: u32) -> Result<bool> {
    // Linux capability API v3
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid:     i32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CapData {
        effective:   u32,
        permitted:   u32,
        inheritable: u32,
    }

    let mut hdr = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let mut data = [
        CapData { effective: 0, permitted: 0, inheritable: 0 },
        CapData { effective: 0, permitted: 0, inheritable: 0 },
    ];

    let rc =
        unsafe { libc::syscall(libc::SYS_capget, &mut hdr as *mut CapHeader, data.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("SYS_capget failed");
    }

    let idx = (cap / 32) as usize;
    let bit = 1u32 << (cap % 32);
    if idx >= data.len() {
        return Ok(false);
    }
    Ok((data[idx].effective & bit) != 0)
}

fn drop_caps() -> Result<()> {
    // The bounding set first: it needs CAP_SETPCAP, which is gone once the
    // other sets are cleared. Left full, it would give root everything back at
    // the exec under --allow-new-privs.
    drop_bounding_set()?;

    // Clear ambient caps (best-effort; older kernels may ENOSYS).
    let rc = unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOSYS) {
            return Err(e).context("prctl(PR_CAP_AMBIENT_CLEAR_ALL) failed");
        }
        debug!("PR_CAP_AMBIENT_CLEAR_ALL not supported (ENOSYS); continuing");
    }

    // Clear effective/permitted/inheritable sets for self.
    clear_capsets().context("capset clear failed")
}

fn drop_bounding_set() -> Result<()> {
    const CAP_SETPCAP: u32 = 8;

    let can_drop_bset = have_cap_in_effective(CAP_SETPCAP)?;
    if !can_drop_bset {
        warn!("CAP_SETPCAP not in effective set; skipping PR_CAPBSET_DROP (bounding set)");
        return Ok(());
    }

    let last = read_last_cap();
    for cap in 0..=last {
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong) };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            // If we lost CAP_SETPCAP mid-way (or policy blocks it), stop and warn.
            if e.raw_os_error() == Some(libc::EPERM) {
                warn!(cap, "PR_CAPBSET_DROP EPERM; stopping bounding-set drops");
                break;
            }
            return Err(e).with_context(|| format!("prctl(PR_CAPBSET_DROP, {}) failed", cap));
        }
    }

    Ok(())
}

fn clear_capsets() -> Result<()> {
    // Linux capability API v3 (64-bit caps in data[0] and data[1])
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;

    #[repr(C)]
    struct __user_cap_header_struct {
        version: u32,
        pid:     i32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct __user_cap_data_struct {
        effective:   u32,
        permitted:   u32,
        inheritable: u32,
    }

    let mut hdr = __user_cap_header_struct { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let data = [
        __user_cap_data_struct { effective: 0, permitted: 0, inheritable: 0 },
        __user_cap_data_struct { effective: 0, permitted: 0, inheritable: 0 },
    ];

    let rc = unsafe {
        libc::syscall(libc::SYS_capset, &mut hdr as *mut __user_cap_header_struct, data.as_ptr())
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("SYS_capset failed");
    }

    Ok(())
}

fn expand_seccomp_items(items: &[String]) -> Result<HashSet<String>> {
    let mut out: HashSet<String> = HashSet::new();

    for item in items {
        if let Some(list_name) = item.strip_prefix('@') {
            match list_name {
                "default" => out.extend(SECCOMP_LIST_DEFAULT.iter().map(|s| (*s).to_string())),
                "mount" => out.extend(SECCOMP_LIST_MOUNT.iter().map(|s| (*s).to_string())),
                other => bail!("unknown seccomp list: @{}", other),
            }
        } else {
            out.insert(item.clone());
        }
    }

    Ok(out)
}

fn install_seccomp_from_lists_and_names(
    filter_items: &[String],
    allow_items: &[String],
) -> Result<()> {
    let mut filter =
        ScmpFilterContext::new(ScmpAction::Allow).context("ScmpFilterContext::new failed")?;

    let deny = ScmpAction::Errno(libc::EPERM);

    let mut blocked = expand_seccomp_items(filter_items)?;
    let allowed = expand_seccomp_items(allow_items)?;

    // Remove allowed from blocked (including list expansions).
    for a in &allowed {
        blocked.remove(a);
    }

    // clone3 can do all that clone can, so blocking one alone is no block.
    if blocked.contains("clone") && !allowed.contains("clone3") {
        blocked.insert("clone3".to_string());
    }

    // Warn about allow items that don’t correspond to any known syscall on this platform.
    // (Lists are already validated in expand_seccomp_items.)
    for a in &allowed {
        if a == "clone" || a == "personality" {
            continue; // special-cased, may not be a normal add_rule anyway
        }
        if ScmpSyscall::from_name(a).is_err() {
            tracing::warn!(
                item = a,
                "seccomp-allow: not a known syscall on this platform (no effect here)"
            );
        }
    }

    // Apply rules (with special behavior for clone/personality).
    for name in blocked.iter() {
        match name.as_str() {
            "clone" => install_clone_namespace_block(&mut filter, deny)
                .context("failed to install clone namespace block")?,
            "clone3" => {
                install_clone3_block(&mut filter).context("failed to install clone3 block")?
            }
            "personality" => install_personality_block(&mut filter, deny)
                .context("failed to install personality block")?,
            other => {
                let Ok(sc) = ScmpSyscall::from_name(other) else {
                    // Not present on this arch/kernel/libseccomp — skip quietly.
                    continue;
                };
                filter
                    .add_rule(deny, sc)
                    .with_context(|| format!("seccomp add_rule({}) failed", other))?;

                tracing::debug!(syscall = other, "seccomp: blocked syscall (EPERM)");
            }
        }
    }

    filter.load().context("seccomp load failed")?;
    Ok(())
}

fn install_clone_namespace_block(filter: &mut ScmpFilterContext, deny: ScmpAction) -> Result<()> {
    let Ok(clone_sc) = ScmpSyscall::from_name("clone") else {
        return Ok(()); // syscall not available
    };

    // Deny clone() when any CLONE_NEW* flag is set in arg0, but allow normal thread clone.
    let ns_flags: &[u64] = &[
        libc::CLONE_NEWNS as u64,
        libc::CLONE_NEWUTS as u64,
        libc::CLONE_NEWIPC as u64,
        libc::CLONE_NEWUSER as u64,
        libc::CLONE_NEWPID as u64,
        libc::CLONE_NEWNET as u64,
        libc::CLONE_NEWCGROUP as u64,
    ];

    for &flag in ns_flags {
        // Match if (arg0 & flag) == flag
        let cmp = ScmpArgCompare::new(0, ScmpCompareOp::MaskedEqual(flag), flag);
        filter.add_rule_conditional(deny, clone_sc, &[cmp]).with_context(|| {
            format!("seccomp add_rule_conditional(clone, flag=0x{:x}) failed", flag)
        })?;

        tracing::debug!(
            syscall = "clone",
            flag = format_args!("0x{:x}", flag),
            "seccomp: blocked clone when namespace flag is set (EPERM)"
        );
    }

    Ok(())
}

/// Refuse clone3 altogether, as Docker does: its flags are in memory, where
/// seccomp cannot look. ENOSYS rather than EPERM, because that makes the C
/// library fall back to clone, whose flags are checked.
fn install_clone3_block(filter: &mut ScmpFilterContext) -> Result<()> {
    // By number: an older libseccomp may not know the name.
    let clone3 = ScmpSyscall::from(libc::SYS_clone3 as i32);
    filter
        .add_rule(ScmpAction::Errno(libc::ENOSYS), clone3)
        .context("seccomp add_rule(clone3) failed")?;

    tracing::debug!(syscall = "clone3", "seccomp: blocked syscall (ENOSYS)");
    Ok(())
}

fn install_personality_block(filter: &mut ScmpFilterContext, deny: ScmpAction) -> Result<()> {
    let Ok(pers_sc) = ScmpSyscall::from_name("personality") else {
        return Ok(()); // syscall not available
    };

    // Allow personality(0); deny any other value.
    let cmp = ScmpArgCompare::new(0, ScmpCompareOp::NotEqual, 0);
    filter
        .add_rule_conditional(deny, pers_sc, &[cmp])
        .context("seccomp add_rule_conditional(personality != 0) failed")?;

    tracing::debug!(syscall = "personality", "seccomp: blocked personality(arg0 != 0) (EPERM)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_a_repeatable_path_flag_that_turns_landlock_on() {
        let args =
            Args::try_parse_from(["restricted-exec", "--list", "/a", "--list", "/b", "--", "true"])
                .unwrap();
        assert_eq!(args.list, [PathBuf::from("/a"), PathBuf::from("/b")]);
        assert!(landlock_requested(&args));
    }

    #[test]
    fn list_grants_listing_directories_and_nothing_else() {
        assert_eq!(access_list(), AccessFs::ReadDir);
        let file_rights = AccessFs::from_file(ABI::V6);
        assert!((access_list() & file_rights).is_empty(), "no right a file rule could carry");
    }

    #[test]
    fn a_user_whose_ids_would_leave_the_command_as_root_is_refused() {
        assert!(check_target_ids(0, 0).is_err());
        assert!(check_target_ids(0, 1000).is_err());
        assert!(check_target_ids(libc::uid_t::MAX, 1000).is_err());
        assert!(check_target_ids(1000, libc::gid_t::MAX).is_err());
        assert!(check_target_ids(1, 1).is_ok());
        // Root's group is not root: some accounts have it as their own.
        assert!(check_target_ids(1000, 0).is_ok());
    }

    #[test]
    fn owner_is_a_uid_and_a_path_and_nothing_else() {
        let path = "/definitely/not/here";
        let key = normalize_path(Path::new(path));
        assert_eq!(owner_map(&[format!("1000:{path}")]).unwrap().get(&key), Some(&1000));

        // The same pair twice says the same thing; two uids for one path do not.
        owner_map(&[format!("7:{path}"), format!("7:{path}")]).unwrap();
        let clash = owner_map(&[format!("7:{path}"), format!("8:{path}")]).unwrap_err().to_string();
        assert!(clash.contains("both uid 7 and uid 8"), "{clash}");

        for spec in [path.to_string(), format!("nobody:{path}"), "7:".to_string()] {
            assert!(owner_map(std::slice::from_ref(&spec)).is_err(), "{spec:?} is not UID:PATH");
        }
    }

    #[test]
    fn a_rule_is_dropped_when_the_path_is_not_the_uids_it_requires() {
        let dir = std::env::temp_dir()
            .join(format!("restricted-exec-owner-{}", unsafe { libc::getpid() }));
        std::fs::create_dir_all(&dir).unwrap();
        let mine = unsafe { libc::getuid() };
        let access = make_bitflags!(AccessFs::{ ReadFile | ReadDir });

        // Ours: the rule stands, and it is the fd that was checked.
        assert!(build_path_rule(&dir, access, ABI::V6, Some(mine)).unwrap().is_some());
        // Not ours, as far as the caller's requirement is concerned: dropped
        // rather than fatal, so the other paths of the same call stand (§7.3).
        assert!(build_path_rule(&dir, access, ABI::V6, Some(mine + 1)).unwrap().is_none());
        // No requirement: unchanged.
        assert!(build_path_rule(&dir, access, ABI::V6, None).unwrap().is_some());

        // A file keeps only file-legal rights, decided from the same fstat.
        let file = dir.join("f");
        std::fs::write(&file, b".").unwrap();
        let rule = build_path_rule(&file, access, ABI::V6, Some(mine)).unwrap();
        assert!(rule.is_some());
        assert!(build_path_rule(&file, access, ABI::V6, Some(mine + 1)).unwrap().is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_file_given_to_list_is_refused() {
        let mut allow = BTreeMap::new();
        let file = std::env::current_exe().unwrap();
        let refused = add_list_path(&mut allow, file).unwrap_err().to_string();
        assert!(refused.contains("--list needs a directory"), "{refused}");
        assert!(allow.is_empty());

        let dir = std::env::temp_dir();
        add_list_path(&mut allow, dir.clone()).unwrap();
        assert_eq!(allow.get(&normalize_path(&dir)), Some(&access_list()));
    }
}
