// SPDX-License-Identifier: MPL-2.0
//! SMK (taxonomy category 8): the built `panic-attack` binary starts, answers
//! and exits cleanly. Nothing here needs network or an external tool, so none
//! of these tests can pass by skipping; each asserts on real output and has a
//! negative control.
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_panic-attack"))
}

#[test]
fn version_prints_the_package_version() {
    let out = bin().arg("--version").output().expect("spawn panic-attack");
    assert!(out.status.success(), "exit: {:?}", out.status);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "version output {stdout:?} lacks {}",
        env!("CARGO_PKG_VERSION")
    );
}

#[test]
fn help_lists_the_core_subcommands() {
    let out = bin().arg("--help").output().expect("spawn panic-attack");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for sub in ["assail", "assault", "adjudicate", "aggregate", "describe-contract"] {
        assert!(stdout.contains(sub), "--help does not mention `{sub}`");
    }
}

#[test]
fn describe_contract_emits_json_carrying_the_cli_version() {
    let out = bin()
        .arg("describe-contract")
        .output()
        .expect("spawn panic-attack");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("\"cli_version\": \"{}\"", env!("CARGO_PKG_VERSION"))),
        "contract lacks the cli_version:\n{stdout}"
    );
}

// Negative controls: a smoke test that cannot fail proves nothing.
#[test]
fn unknown_subcommand_exits_nonzero() {
    let out = bin()
        .arg("no-such-subcommand")
        .output()
        .expect("spawn panic-attack");
    assert!(!out.status.success());
}

#[test]
fn assailing_a_missing_target_exits_nonzero() {
    let out = bin()
        .args(["assail", "/nonexistent/proven-smoke-target"])
        .output()
        .expect("spawn panic-attack");
    assert!(!out.status.success());
}
