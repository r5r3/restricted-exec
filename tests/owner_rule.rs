//! `--owner UID:PATH` against the running kernel: a path that is not owned by
//! the uid the caller required loses its rule, and loses it alone.
//!
//! This is §7.3 of the self-service bucket design, at the level it is enforced.
//! A registration proves who owns a directory once; the document then outlives
//! the filesystem state it described, so the proof is repeated here, on the
//! descriptor each Landlock rule is built from. What it defeats is a registered
//! directory replaced by a symbolic link to somebody else's: the rule would
//! otherwise be built on the resolved target, and the worker — running as the
//! owner — would serve it to everyone the bucket is shared with.
//!
//! Ownership is compared as a number, so a wrong *requirement* on a directory we
//! own is the same test as a right requirement on a directory we do not, and it
//! needs no second account.
//!
//! On a kernel that does not enforce Landlock the kernel tests say so and pass,
//! having nothing to test.

use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const BIN: &str = env!("CARGO_BIN_EXE_restricted-exec");
const SECRET: &str = "the contents";

/// A directory holding one readable file, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("restricted-exec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("secret.txt"), SECRET).unwrap();
        Self(dir)
    }

    fn file(&self) -> String {
        self.0.join("secret.txt").to_str().unwrap().to_string()
    }

    fn uid(&self) -> u32 {
        std::fs::metadata(&self.0).unwrap().uid()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `cmd` under `restricted-exec --ro <a> --ro <b> [--owner UID:PATH] --resolve-libs`.
///
/// Two readable directories in every call, so a dropped rule can be told from a
/// launch that failed altogether.
fn confined(a: &Path, b: &Path, owner: Option<String>, cmd: &[&str]) -> Output {
    let mut command = Command::new(BIN);
    command.arg("--ro").arg(a).arg("--ro").arg(b);
    if let Some(owner) = owner {
        command.arg("--owner").arg(owner);
    }
    command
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

fn landlock_enforced() -> bool {
    let out = Command::new(BIN).args(["--rox", "/", "--", "true"]).output().expect("run");
    if !out.status.success() {
        eprintln!("skipped: Landlock is not enforced here: {}", shown(&out));
    }
    out.status.success()
}

#[test]
fn a_path_owned_by_the_uid_required_keeps_its_rule() {
    if !landlock_enforced() {
        return;
    }
    let (mine, other) = (Scratch::new("owner-ok"), Scratch::new("owner-ok-2"));
    let owner = Some(format!("{}:{}", mine.uid(), mine.0.display()));
    let read = confined(&mine.0, &other.0, owner, &["cat", &mine.file()]);
    assert!(read.status.success(), "{}", shown(&read));
    // `contains`, not `==`: the launcher logs to stdout, so anything it warned
    // about shares the stream with the command's own output.
    assert!(String::from_utf8_lossy(&read.stdout).contains(SECRET), "{}", shown(&read));
    assert!(!shown(&read).contains("dropping it from the ruleset"), "{}", shown(&read));
}

#[test]
fn only_the_path_whose_owner_is_wrong_loses_its_rule() {
    if !landlock_enforced() {
        return;
    }
    let (mine, other) = (Scratch::new("owner-bad"), Scratch::new("owner-bad-2"));
    // The same directory, required to belong to a uid that does not own it.
    let owner = || Some(format!("{}:{}", mine.uid() + 1, mine.0.display()));

    let read = confined(&mine.0, &other.0, owner(), &["cat", &mine.file()]);
    assert!(!read.status.success(), "{}", shown(&read));
    assert!(
        String::from_utf8_lossy(&read.stderr).contains("Permission denied"),
        "{}",
        shown(&read)
    );
    assert!(!String::from_utf8_lossy(&read.stdout).contains(SECRET), "{}", shown(&read));
    // Named, with both uids, so an operator can tell this from a mode problem.
    assert!(shown(&read).contains("dropping it from the ruleset"), "{}", shown(&read));

    // The granularity: the other path of the same call is untouched. One
    // directory changing underneath must not take the rest with it.
    let untouched = confined(&mine.0, &other.0, owner(), &["cat", &other.file()]);
    assert!(untouched.status.success(), "{}", shown(&untouched));
    assert!(String::from_utf8_lossy(&untouched.stdout).contains(SECRET), "{}", shown(&untouched));
}

#[test]
fn an_owner_for_a_path_with_no_rule_is_reported() {
    let (mine, other) = (Scratch::new("owner-unruled"), Scratch::new("owner-unruled-2"));
    let elsewhere = Some(format!("{}:/definitely/not/here", mine.uid()));
    let out = confined(&mine.0, &other.0, elsewhere, &["true"]);
    assert!(shown(&out).contains("no rule grants"), "{}", shown(&out));
}

#[test]
fn a_malformed_owner_is_refused_before_anything_runs() {
    let (mine, other) = (Scratch::new("owner-bogus"), Scratch::new("owner-bogus-2"));
    for bad in ["nobody:/tmp", "/tmp", "7:"] {
        let out = confined(&mine.0, &other.0, Some(bad.to_string()), &["true"]);
        assert!(!out.status.success(), "{bad:?}: {}", shown(&out));
        assert!(shown(&out).contains("--owner"), "{bad:?}: {}", shown(&out));
    }
}
