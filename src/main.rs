use forge_scan::blueprint::{
    check_forge_yaml_file, format_check_text, format_verify_verifier_text, run_verify_verifier,
};
use forge_scan::fuzz::{format_fuzz_text, fuzz_repo, FuzzOptions};
use forge_scan::init_spec::init_forge_spec;
use forge_scan::reporting::{format_sarif_report, write_baseline_file};
use forge_scan::scanner::{format_text_report, scan_repo, ScanOptions};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

fn print_usage() {
    eprintln!(
        "forge-scan v{} — 100% local-first polyglot sink-first scanner, white-box fuzzer & blueprint verifier\n\n\
         USAGE:\n\
           forge-scan scan <dir> [--json] [--sarif] [--sarif-out <file>] [--baseline <file>] [--write-baseline <file>] [--strict] [--diff] [--include-tests] [--rules <sinks.toml>] [--max-findings N]\n\
           forge-scan fuzz <dir> [--json] [--strict] [--spec forge.yaml] [--steps N] [--workers N] [--timeout-ms N] [--include-tests] [--url http://127.0.0.1:<port>/...] [--method POST] [--body '<json>']\n\
           forge-scan init <dir> [--out forge.yaml] [--dry-run] [--llm] [--json]\n\
           forge-scan check <forge.yaml> [--json]\n\
           forge-scan verify-verifier [--bundle <dir>] [--custom-trap <forge.yaml>] [--json]\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(2);
    }

    match args[1].as_str() {
        "scan" => cmd_scan(&args[2..]),
        "fuzz" => cmd_fuzz(&args[2..]),
        "init" => cmd_init(&args[2..]),
        "check" => cmd_check(&args[2..]),
        "verify-verifier" => cmd_verify_verifier(&args[2..]),
        "-h" | "--help" | "help" => print_usage(),
        "-V" | "--version" => println!("forge-scan {}", env!("CARGO_PKG_VERSION")),
        other => {
            eprintln!("unknown subcommand: `{other}`");
            print_usage();
            process::exit(2);
        }
    }
}

fn cmd_scan(args: &[String]) {
    let mut dir: Option<PathBuf> = None;
    let mut json_out = false;
    let mut sarif_out = false;
    let mut sarif_file: Option<PathBuf> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut write_baseline_path: Option<PathBuf> = None;
    let mut strict = false;
    let mut diff_only = false;
    let mut include_tests = false;
    let mut rules_override: Option<PathBuf> = None;
    let mut max_findings: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--sarif" => sarif_out = true,
            "--sarif-out" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing path after --sarif-out");
                    process::exit(2);
                }
                sarif_file = Some(PathBuf::from(&args[i]));
            }
            "--baseline" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing path after --baseline");
                    process::exit(2);
                }
                baseline_path = Some(PathBuf::from(&args[i]));
            }
            "--write-baseline" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing path after --write-baseline");
                    process::exit(2);
                }
                write_baseline_path = Some(PathBuf::from(&args[i]));
            }
            "--strict" => strict = true,
            "--diff" => diff_only = true,
            "--include-tests" => include_tests = true,
            "--rules" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing path after --rules");
                    process::exit(2);
                }
                rules_override = Some(PathBuf::from(&args[i]));
            }
            "--max-findings" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing integer after --max-findings");
                    process::exit(2);
                }
                match args[i].parse::<usize>() {
                    Ok(n) => max_findings = Some(n),
                    Err(_) => {
                        eprintln!("invalid integer for --max-findings: {}", args[i]);
                        process::exit(2);
                    }
                }
            }
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            other if other.starts_with('-') => {
                eprintln!("unknown flag: `{other}`");
                process::exit(2);
            }
            path_arg => {
                dir = Some(PathBuf::from(path_arg));
            }
        }
        i += 1;
    }

    let root = dir.unwrap_or_else(|| PathBuf::from("."));
    let opts = ScanOptions {
        root,
        diff_only,
        include_tests,
        rules_override,
        max_findings,
        baseline_path,
    };

    let report = match scan_repo(&opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("forge-scan error: {e}");
            process::exit(1);
        }
    };

    if let Some(ref bpath) = write_baseline_path {
        match write_baseline_file(bpath, &report.findings) {
            Ok(count) => {
                if !json_out && !sarif_out {
                    eprintln!("Wrote {} baseline entry(ies) to {}", count, bpath.display());
                }
            }
            Err(e) => {
                eprintln!("forge-scan error: {e}");
                process::exit(1);
            }
        }
    }

    if let Some(ref spath) = sarif_file {
        match format_sarif_report(&report) {
            Ok(sarif_str) => {
                if let Some(parent) = spath.parent() {
                    if !parent.as_os_str().is_empty() {
                        if let Err(e) = fs::create_dir_all(parent) {
                            eprintln!("failed to create SARIF output directory: {e}");
                            process::exit(1);
                        }
                    }
                }
                if let Err(e) = fs::write(spath, format!("{sarif_str}\n")) {
                    eprintln!("failed to write SARIF file `{}`: {e}", spath.display());
                    process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("{e}");
                process::exit(1);
            }
        }
    }

    if sarif_out {
        match format_sarif_report(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("{e}");
                process::exit(1);
            }
        }
    } else if json_out {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("failed to serialize JSON report: {e}");
                process::exit(1);
            }
        }
    } else {
        print!("{}", format_text_report(&report));
        if !report.findings.is_empty() {
            println!(
                "\nNext: run `forge-scan init .` to draft rules for these paths.\n\
                 Audit the source & docs: https://github.com/mack-s-org/forge-scan"
            );
        }
    }

    if strict {
        let crit = report
            .summary_by_severity
            .get("critical")
            .copied()
            .unwrap_or(0);
        let high = report
            .summary_by_severity
            .get("high")
            .copied()
            .unwrap_or(0);
        if crit + high > 0 {
            process::exit(1);
        }
    }
}

fn cmd_fuzz(args: &[String]) {
    let mut dir: Option<PathBuf> = None;
    let mut json_out = false;
    let mut strict = false;
    let mut workers: usize = 20;
    let mut steps: usize = 20;
    let mut timeout_ms: u64 = 6_000;
    let mut include_tests = false;
    let mut spec_path: Option<PathBuf> = None;
    let mut local_url: Option<String> = None;
    let mut local_method = "POST".to_string();
    let mut local_body: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--strict" => strict = true,
            "--include-tests" => include_tests = true,
            "--spec" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing forge.yaml path after --spec");
                    process::exit(2);
                }
                spec_path = Some(PathBuf::from(&args[i]));
            }
            "--steps" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing integer after --steps");
                    process::exit(2);
                }
                match args[i].parse::<usize>() {
                    Ok(n) => steps = n,
                    Err(_) => {
                        eprintln!("invalid integer for --steps: {}", args[i]);
                        process::exit(2);
                    }
                }
            }
            "--workers" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing integer after --workers");
                    process::exit(2);
                }
                match args[i].parse::<usize>() {
                    Ok(n) => workers = n,
                    Err(_) => {
                        eprintln!("invalid integer for --workers: {}", args[i]);
                        process::exit(2);
                    }
                }
            }
            "--timeout-ms" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing integer after --timeout-ms");
                    process::exit(2);
                }
                match args[i].parse::<u64>() {
                    Ok(n) => timeout_ms = n,
                    Err(_) => {
                        eprintln!("invalid integer for --timeout-ms: {}", args[i]);
                        process::exit(2);
                    }
                }
            }
            "--url" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing loopback URL after --url");
                    process::exit(2);
                }
                local_url = Some(args[i].clone());
            }
            "--method" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing HTTP method after --method");
                    process::exit(2);
                }
                local_method = args[i].to_ascii_uppercase();
            }
            "--body" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing JSON body after --body");
                    process::exit(2);
                }
                local_body = Some(args[i].clone());
            }
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            other if other.starts_with('-') => {
                eprintln!("unknown flag: `{other}`");
                process::exit(2);
            }
            path_arg => {
                dir = Some(PathBuf::from(path_arg));
            }
        }
        i += 1;
    }

    let root = dir.unwrap_or_else(|| PathBuf::from("."));
    let opts = FuzzOptions {
        root,
        workers,
        steps,
        timeout_ms,
        include_tests,
        spec_path,
        local_url,
        local_method,
        local_body,
    };

    let report = match fuzz_repo(&opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("forge-scan fuzz error: {e}");
            process::exit(1);
        }
    };

    if json_out {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("failed to serialize JSON fuzz report: {e}");
                process::exit(1);
            }
        }
    } else {
        print!("{}", format_fuzz_text(&report));
        if !report.confirmed_exploits.is_empty() {
            println!(
                "\nNext: run `forge-scan init .` to draft rules for these broken paths.\n\
                 Audit the source & docs: https://github.com/mack-s-org/forge-scan"
            );
        }
    }

    if strict && !report.confirmed_exploits.is_empty() {
        process::exit(1);
    }
}

fn cmd_init(args: &[String]) {
    let mut dir: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut use_llm = false;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing path after --out");
                    process::exit(2);
                }
                out_path = Some(PathBuf::from(&args[i]));
            }
            "--dry-run" => dry_run = true,
            "--llm" => use_llm = true,
            "--json" => json_out = true,
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            other if other.starts_with('-') => {
                eprintln!("unknown flag: `{other}`");
                process::exit(2);
            }
            path_arg => {
                dir = Some(PathBuf::from(path_arg));
            }
        }
        i += 1;
    }

    let root = dir.unwrap_or_else(|| PathBuf::from("."));
    let target = out_path.unwrap_or_else(|| root.join("forge.yaml"));

    match init_forge_spec(&root, &target, dry_run, use_llm) {
        Ok(res) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                if dry_run {
                    println!("{}", res.yaml_content);
                } else {
                    println!(
                        "Wrote {} ({} critical sinks, {} AI/MCP tools discovered).",
                        res.output_path, res.discovered_sinks, res.discovered_ai_tools
                    );
                }
                if res.sysverify_ran {
                    println!(
                        "forge-sysverify: ok={} | {}",
                        res.sysverify_ok.unwrap_or(false),
                        res.sysverify_output.unwrap_or_default()
                    );
                }
            }
        }
        Err(e) => {
            eprintln!("forge-scan init error: {e}");
            process::exit(1);
        }
    }
}

fn cmd_check(args: &[String]) {
    let mut spec_path: Option<PathBuf> = None;
    let mut json_out = false;

    for arg in args {
        match arg.as_str() {
            "--json" => json_out = true,
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            other if other.starts_with('-') => {
                eprintln!("unknown flag: `{other}`");
                process::exit(2);
            }
            path_arg => spec_path = Some(PathBuf::from(path_arg)),
        }
    }

    let path = spec_path.unwrap_or_else(|| PathBuf::from("forge.yaml"));
    let report = match check_forge_yaml_file(&path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("forge-scan check error: {e}");
            process::exit(1);
        }
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        print!("{}", format_check_text(&report));
    }

    if !report.passed {
        process::exit(1);
    }
}

fn cmd_verify_verifier(args: &[String]) {
    let mut bundle_dir: Option<PathBuf> = None;
    let mut custom_trap: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--bundle" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing directory path after --bundle");
                    process::exit(2);
                }
                bundle_dir = Some(PathBuf::from(&args[i]));
            }
            "--custom-trap" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing forge.yaml path after --custom-trap");
                    process::exit(2);
                }
                custom_trap = Some(PathBuf::from(&args[i]));
            }
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            other => {
                eprintln!("unknown flag: `{other}`");
                process::exit(2);
            }
        }
        i += 1;
    }

    let report = match run_verify_verifier(bundle_dir.as_deref(), custom_trap.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("forge-scan verify-verifier error: {e}");
            process::exit(1);
        }
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        print!("{}", format_verify_verifier_text(&report));
    }

    let bundle_ok = report.external_bundle.as_ref().is_none_or(|b| b.passed);
    let ok = report.control_passed
        && report.traps_blocked == report.traps_total
        && report.silicon_receipt.bytes_match
        && report.silicon_receipt.merkle_inclusion_valid
        && report.silicon_receipt.merkle_consistency_valid
        && bundle_ok;
    if !ok {
        process::exit(1);
    }
}
