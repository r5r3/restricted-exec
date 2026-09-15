//! `--list` against the running kernel: beneath a listed directory, directories
//! can be listed and entries stat'ed, and no file can be read or created.
//!
//! Each command runs in its own `restricted-exec`, with `--resolve-libs` so the
//! command's own libraries are readable. On a kernel that does not enforce
//! Landlock the kernel tests say so and pass, having nothing to test.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

const BIN: &str = env!("CARGO_BIN_EXE_restricted-exec");
const SECRET: &str = "the contents";

/// A directory with a file and a subdirectory holding another, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("restricted-exec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("secret.txt"), SECRET).unwrap();
        std::fs::write(dir.join("sub").join("deeper.txt"), "deeper").unwrap();
        Self(dir)
    }

    fn join(&self, rel: &str) -> String {
        self.0.join(rel).to_str().unwrap().to_string()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `cmd` under `restricted-exec <flag> <dir> --resolve-libs`.
fn confined(flag: &str, dir: &Path, cmd: &[&str]) -> Output {
    Command::new(BIN)
        .arg(flag)
        .arg(dir)
        .arg("--resolve-libs")
        .arg("--")
        .args(cmd)
        // No locale files to read: they are outside every rule.
        .env("LC_ALL", "C")
        .output()
        .expect("run restricted-exec")
}

fn shown(out: &Output) -> String {
    format!(
        "status {}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Whether this kernel enforces Landlock: `restricted-exec` refuses to run
/// anything when it does not. `--rox`, since running a dynamically linked `true`
/// needs its loader executable.
fn landlock_enforced() -> bool {
    let out = Command::new(BIN).args(["--rox", "/", "--", "true"]).output().expect("run");
    if !out.status.success() {
        eprintln!("skipped: Landlock is not enforced here: {}", shown(&out));
    }
    out.status.success()
}

#[test]
fn a_listed_directory_is_listed_and_its_entries_stated_and_no_file_is_read() {
    if !landlock_enforced() {
        return;
    }
    let s = Scratch::new("list");

    let listed = confined("--list", &s.0, &["ls", &s.join("")]);
    assert!(listed.status.success(), "{}", shown(&listed));
    let names = String::from_utf8_lossy(&listed.stdout);
    assert!(names.contains("secret.txt") && names.contains("sub"), "{}", shown(&listed));

    // The rule covers every directory beneath the one named.
    let deeper = confined("--list", &s.0, &["ls", &s.join("sub")]);
    assert!(String::from_utf8_lossy(&deeper.stdout).contains("deeper.txt"), "{}", shown(&deeper));

    let stated = confined("--list", &s.0, &["stat", "-c", "%s", &s.join("secret.txt")]);
    assert!(stated.status.success(), "{}", shown(&stated));
    assert_eq!(String::from_utf8_lossy(&stated.stdout).trim(), SECRET.len().to_string());

    let read = confined("--list", &s.0, &["cat", &s.join("secret.txt")]);
    assert!(!read.status.success(), "{}", shown(&read));
    assert!(
        String::from_utf8_lossy(&read.stderr).contains("Permission denied"),
        "{}",
        shown(&read)
    );
    assert!(!String::from_utf8_lossy(&read.stdout).contains(SECRET), "{}", shown(&read));

    let created = confined("--list", &s.0, &["touch", &s.join("new.txt")]);
    assert!(!created.status.success(), "{}", shown(&created));
    assert!(!s.0.join("new.txt").exists());
}

/// The control: the same read under `--ro` succeeds, so the refusal above is
/// `--list`'s and not something else about the launch.
#[test]
fn the_same_file_is_read_under_ro() {
    if !landlock_enforced() {
        return;
    }
    let s = Scratch::new("ro");
    let read = confined("--ro", &s.0, &["cat", &s.join("secret.txt")]);
    assert!(read.status.success(), "{}", shown(&read));
    assert_eq!(String::from_utf8_lossy(&read.stdout), SECRET);
}

#[test]
fn a_file_given_to_list_is_refused_before_anything_runs() {
    let s = Scratch::new("file");
    let out = confined("--list", &s.0.join("secret.txt"), &["true"]);
    assert!(!out.status.success(), "{}", shown(&out));
    // `restricted-exec` logs to stdout.
    assert!(shown(&out).contains("--list needs a directory"), "{}", shown(&out));
}
