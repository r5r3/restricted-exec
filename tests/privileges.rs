//! `--seccomp-filter` and `--drop-caps`, seen from inside the command.

use std::process::{Command, Output};

const EXE: &str = env!("CARGO_BIN_EXE_restricted-exec");

fn shown(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// Not a test of its own: `clone3_under` runs it inside the sandbox. An empty
/// clone3 call creates nothing. EINVAL is the kernel's answer to it, so the call
/// got through; anything else is the filter's.
#[test]
#[ignore = "run by the other tests"]
fn probe() {
    let rc = unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0usize) };
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap();
    // Threads and processes have to work with clone3 refused.
    std::thread::spawn(|| ()).join().unwrap();
    assert!(Command::new("true").status().unwrap().success());
    println!("clone3 rc={rc} errno={errno};");
}

fn clone3_under(options: &[&str]) -> i32 {
    let out = Command::new(EXE)
        .args(options)
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "probe", "--nocapture"])
        .output()
        .unwrap();
    let text = shown(&out);
    assert!(out.status.success(), "{text}");
    let (_, rest) = text.split_once("clone3 rc=-1 errno=").unwrap_or_else(|| panic!("{text}"));
    rest.split_once(';').unwrap().0.parse().unwrap()
}

#[test]
fn clone3_is_refused_wherever_clone_is() {
    assert_eq!(clone3_under(&[]), libc::EINVAL, "without a filter the call reaches the kernel");
    for item in ["@default", "@mount", "clone", "clone3"] {
        assert_eq!(clone3_under(&["--seccomp-filter", item]), libc::ENOSYS, "{item}");
    }
    assert_eq!(clone3_under(&["--seccomp-filter", "keyctl"]), libc::EINVAL);
    // Taken out by name, or with the clone it goes with.
    for list in ["clone3", "@mount"] {
        let options = ["--seccomp-filter", "@mount", "--seccomp-allow", list];
        assert_eq!(clone3_under(&options), libc::EINVAL, "{list}");
    }
}

#[test]
fn drop_caps_leaves_root_nothing_to_get_back() {
    // Root of a user namespace of its own: has every capability there.
    let as_root = |options: &[&str]| {
        Command::new("unshare")
            .args(["-r", EXE])
            .args(options)
            .args(["--", "cat", "/proc/self/status"])
            .output()
    };
    let set = |text: &str, name: &str| -> u64 {
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .unwrap_or_else(|| panic!("{text}"));
        u64::from_str_radix(line.trim(), 16).unwrap()
    };
    match as_root(&["--allow-new-privs"]) {
        Ok(out) if out.status.success() => {
            assert_ne!(set(&shown(&out), "CapEff:"), 0, "nothing to drop here");
        }
        _ => {
            eprintln!("skipped: no user namespaces here");
            return;
        }
    }
    for options in [&["--drop-caps"][..], &["--drop-caps", "--allow-new-privs"][..]] {
        let out = as_root(options).unwrap();
        let text = shown(&out);
        assert!(out.status.success(), "{text}");
        for name in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
            assert_eq!(set(&text, name), 0, "{options:?} {name}\n{text}");
        }
    }
}
