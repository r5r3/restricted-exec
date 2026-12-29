//! `--user` does not take root, under any name, and says why.
//!
//! Refused before the check that the caller is root, so this needs no root.

use std::process::Command;

#[test]
fn root_is_refused_by_name_and_by_uid() {
    for user in ["root", "0", "00", "+0"] {
        let out = Command::new(env!("CARGO_BIN_EXE_restricted-exec"))
            .args(["--user", user, "--", "echo", "it ran"])
            .output()
            .expect("run restricted-exec");
        let said = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{user}: {said}");
        assert!(said.contains("uid 0 is root"), "{user}: {said}");
        assert!(!said.contains("it ran"), "{user}: {said}");
    }
}
