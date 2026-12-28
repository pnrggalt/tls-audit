use std::process::Command;

#[test]
fn help_lists_json_and_expiry_warning_options() {
    let output = Command::new(env!("CARGO_BIN_EXE_tls-audit"))
        .arg("--help")
        .output()
        .expect("run tls-audit --help");

    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).expect("help output is UTF-8");
    assert!(help.contains("--json"));
    assert!(help.contains("--expiry-warning-days"));
}

#[test]
fn json_mode_reports_an_unreachable_target() {
    let output = Command::new(env!("CARGO_BIN_EXE_tls-audit"))
        .args(["--json", "127.0.0.1:0"])
        .output()
        .expect("run tls-audit in JSON mode");

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout is a JSON report");
    assert_eq!(report[0]["target"], "127.0.0.1:0");
    assert_eq!(report[0]["tcp_reachable"], false);
    assert!(report[0]["error"].is_string());
}
