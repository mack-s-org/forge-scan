use forge_scan::fuzz::{format_fuzz_text, fuzz_repo, FuzzOptions};
use forge_scan::init_spec::init_forge_spec;
use forge_scan::scanner::{format_text_report, scan_repo, ScanOptions};
use std::env;
use std::path::PathBuf;
use std::process;

fn print_usage() {
    eprintln!(
        "forge-scan v{} — 100% local-first polyglot sink-first scanner & targeted fuzzer\n\n\
         USAGE:\n\
           forge-scan scan <dir> [--json] [--strict] [--diff] [--include-tests] [--rules <sinks.toml>] [--max-findings N]\n\
           forge-scan fuzz <dir> [--json] [--strict] [--spec forge.yaml] [--steps N] [--workers N] [--timeout-ms N] [--include-tests] [--url http://127.0.0.1:<port>/...] [--method POST] [--body '<json>']\n\
           forge-scan init <dir> [--out forge.yaml] [--dry-run] [--llm] [--json]\n",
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
    let mut strict = false;
    let mut diff_only = false;
    let mut include_tests = false;
    let mut rules_override: Option<PathBuf> = None;
    let mut max_findings: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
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
    };

    let report = match scan_repo(&opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("forge-scan error: {e}");
            process::exit(1);
        }
    };

    if json_out {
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
