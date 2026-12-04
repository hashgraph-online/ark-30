//! Execute actual binary with generated stdin inputs; never contact credentials.
use std::{
    io::Write,
    process::{Command, Stdio},
};
fn command(args: &[&str], input: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ark"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
#[test]
fn json_parse_errors_redact_arguments_and_version_has_real_lock_provenance() {
    let error = command(
        &[
            "--json",
            "wallet",
            "unlock",
            "--password",
            "ACCIDENTAL SECRET ARGUMENT",
        ],
        "",
    );
    assert_eq!(error.status.code(), Some(2));
    let result: serde_json::Value = serde_json::from_slice(&error.stdout).unwrap();
    assert_eq!(result["error"]["code"], "arguments_invalid");
    assert!(!String::from_utf8_lossy(&error.stdout).contains("ACCIDENTAL"));
    assert!(!String::from_utf8_lossy(&error.stderr).contains("ACCIDENTAL"));
    let version = command(&["--json", "version"], "");
    assert!(version.status.success());
    let result: serde_json::Value = serde_json::from_slice(&version.stdout).unwrap();
    assert_eq!(result["schema"], "ark30.cli/v1");
    assert_eq!(result["data"]["lock_sha3_512"].as_str().unwrap().len(), 128);
    assert_eq!(result["data"]["release_audit"], "pending");
}
#[test]
fn every_prd_command_family_is_present_and_unknown_arguments_never_fake_success() {
    for family in [
        "wallet",
        "identity",
        "policy",
        "operation",
        "rotate",
        "chain",
        "demo",
        "benchmark",
    ] {
        let output = command(&[family, "--help"], "");
        assert!(output.status.success());
        assert!(!output.stdout.is_empty());
    }
    let unconfigured = std::env::temp_dir().join(format!(
        "ark30-unconfigured-test-{}",
        ark30_cli::public_hex(&ark30_crypto::random_array::<16>().unwrap())
    ));
    let output = command(
        &[
            "--json",
            "--data-dir",
            unconfigured.to_str().unwrap(),
            "demo",
            "run-e2e",
        ],
        "",
    );
    assert_eq!(output.status.code(), Some(3));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["ok"], false);
}

#[test]
fn actual_binary_portable_password_backup_restore_and_overwrite_guards() {
    let root = std::env::temp_dir().join(format!(
        "ark30-process-test-{}",
        ark30_crypto::random_array::<16>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&root).unwrap();
    let run = |wallet: &str, tail: &[&str], input: &str| {
        let mut args = vec![
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "--wallet",
            wallet,
            "--password-stdin",
        ];
        args.extend_from_slice(tail);
        let result = command(&args, input);
        assert!(!String::from_utf8_lossy(&result.stdout).contains("GENERATED PROCESS PASSWORD"));
        assert!(!String::from_utf8_lossy(&result.stderr).contains("GENERATED PROCESS PASSWORD"));
        let json: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        (result.status.code().unwrap(), json)
    };
    assert_eq!(
        run(
            "standard",
            &["chain", "configure", "--topic", "0.0.111"],
            ""
        )
        .0,
        0
    );
    let authority = "01".repeat(64);
    let init = [
        "wallet",
        "init",
        "--portable",
        "--root-authority",
        &authority,
    ];
    // A secret requires a terminating line, a bound, and exact confirmation.
    assert_eq!(run("standard", &init, "GENERATED PROCESS PASSWORD").0, 2);
    assert_eq!(
        run("standard", &init, &format!("{}\n", "x".repeat(1025))).0,
        2
    );
    assert_eq!(
        run("standard", &init, "GENERATED PROCESS PASSWORD\nDIFFERENT\n").0,
        2
    );
    let password = "GENERATED PROCESS PASSWORD\n";
    let (code, created) = run("standard", &init, &password.repeat(2));
    assert_eq!(code, 0);
    assert_eq!(created["data"]["activation_required"], true);
    let vault = root.join("standard/wallet.vault");
    let ciphertext = std::fs::read(&vault).unwrap();
    let mut resumed = init.to_vec();
    resumed.push("--resume-initialization");
    assert_eq!(
        run("standard", &resumed, &password.repeat(2)).1["error"]["code"],
        "already_exists"
    );
    assert_eq!(std::fs::read(&vault).unwrap(), ciphertext);
    assert_eq!(
        run("standard", &["wallet", "status"], "").1["data"]["locked"],
        true
    );
    assert_ne!(run("standard", &["wallet", "unlock"], "WRONG\n").0, 0);
    let authenticated = run("standard", &["wallet", "unlock"], password);
    assert_eq!(authenticated.0, 0);
    assert_eq!(authenticated.1["data"]["reconciliation_required"], true);
    let backup = root.join("backup.vault");
    assert_eq!(
        run(
            "standard",
            &["wallet", "backup", "--file", backup.to_str().unwrap()],
            &password.repeat(3)
        )
        .0,
        0
    );
    assert_eq!(
        run(
            "restored",
            &["wallet", "restore", "--file", backup.to_str().unwrap()],
            &password.repeat(3)
        )
        .0,
        0
    );
    let restored = run(
        "restored",
        &["wallet", "status", "--authenticate"],
        password,
    );
    assert_eq!(restored.0, 0);
    assert_eq!(
        restored.1["data"]["state"],
        created["data"]["status"]["state"]
    );
    assert_eq!(restored.1["data"]["reconciliation_required"], true);
    std::fs::remove_dir_all(root).unwrap();
}
