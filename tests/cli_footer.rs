use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("forge_scan_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn cli_scan_prints_two_line_footer_only_when_findings_present_and_not_json() {
    let bin = env!("CARGO_BIN_EXE_forge-scan");

    // 1. Repo with a critical finding -> text output includes 2-line CTA footer.
    let vuln_dir = temp_dir("footer_vuln");
    fs::write(
        vuln_dir.join("payments.py"),
        "import stripe\n\
         def withdraw(user_id, amount):\n\
             bal = get_balance(user_id)\n\
             if bal >= amount:\n\
                 set_balance(user_id, bal - amount)\n\
                 stripe.Charge.create(amount=amount, currency='usd')\n",
    )
    .unwrap();

    let out = Command::new(bin)
        .args(["scan", vuln_dir.to_str().unwrap()])
        .output()
        .expect("run forge-scan scan on vuln_dir");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Next: run `forge-scan init .`"),
        "expected init CTA line in scan output:\n{stdout}"
    );
    assert!(
        stdout.contains("https://github.com/mack-s-org/forge-scan"),
        "expected public repo link in scan output:\n{stdout}"
    );
    assert!(
        !stdout.contains("forge.sh"),
        "placeholder forge.sh domain must never appear in CLI output:\n{stdout}"
    );

    // 2. --json mode stays valid JSON with NO trailing text footer.
    let json_out = Command::new(bin)
        .args(["scan", vuln_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run forge-scan scan --json");
    assert!(json_out.status.success());
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&json_stdout).expect("stdout must remain valid JSON");
    assert!(
        parsed["findings"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "expected findings in JSON report"
    );
    assert!(
        !json_stdout.contains("Audit the source"),
        "JSON output must not contain plain-text footer"
    );

    // 3. Clean repo with 0 findings -> NO footer.
    let clean_dir = temp_dir("footer_clean");
    fs::write(clean_dir.join("hello.py"), "def add(a, b):\n    return a + b\n").unwrap();
    let clean_out = Command::new(bin)
        .args(["scan", clean_dir.to_str().unwrap()])
        .output()
        .expect("run forge-scan scan on clean_dir");
    assert!(clean_out.status.success());
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout);
    assert!(
        !clean_stdout.contains("Audit the source"),
        "clean repo with 0 findings must not print footer:\n{clean_stdout}"
    );

    let _ = fs::remove_dir_all(&vuln_dir);
    let _ = fs::remove_dir_all(&clean_dir);
}
