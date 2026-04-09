mod context;
mod error;
mod github;
mod lua_engine;
mod scanner;

use std::path::PathBuf;
use std::time::Instant;

use clap::Parser;
use serde::Serialize;

use error::Result;
use lua_engine::LuaEngine;
use scanner::ScanResult;

#[derive(Parser)]
#[command(name = "ai_sniff", version, about = "Detect AI-generated code patterns using LuaJIT rules")]
struct Cli {
    /// Target: local path OR GitHub "owner/repo" (with --github)
    path: Option<String>,

    /// Scan a GitHub repo via API (no clone needed). Pass "owner/repo".
    #[arg(short, long)]
    github: bool,

    /// Batch scan: read targets from file (one per line). Combine with --github for remote batch.
    #[arg(short, long)]
    batch: Option<PathBuf>,

    /// GitHub personal access token (or set GITHUB_TOKEN env)
    /// GitHub personal access token (or set GITHUB_TOKEN env var)
    #[arg(long)]
    token: Option<String>,

    /// Output results as JSON
    #[arg(long)]
    json: bool,

    /// Custom rules directory (default: built-in rules/)
    #[arg(long)]
    rules: Option<PathBuf>,

    /// List all loaded rules
    #[arg(long)]
    list_rules: bool,

    /// Verbose logging
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Serialize)]
struct JsonReport {
    path: String,
    overall_score: f64,
    rules: Vec<JsonRule>,
    stats: JsonStats,
    elapsed_ms: u128,
}

#[derive(Serialize)]
struct JsonRule {
    id: String,
    name: String,
    score: Option<f64>,
    detail: Option<String>,
}

#[derive(Serialize)]
struct JsonStats {
    files: usize,
    dirs: usize,
    commits: usize,
    code_lines: usize,
}

fn default_rules_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let exe_rules = exe.parent().unwrap().join("rules");
        if exe_rules.is_dir() {
            return exe_rules;
        }
    }
    PathBuf::from("rules")
}

fn setup_logger(verbose: bool) {
    let level = if verbose {
        log::LevelFilter::Debug
    } else {
        log::LevelFilter::Info
    };

    fern::Dispatch::new()
        .format(|out, message, record| {
            out.finish(format_args!(
                "[{}][{}] {}",
                humantime::format_rfc3339_seconds(std::time::SystemTime::now()),
                record.level(),
                message
            ))
        })
        .level(level)
        .chain(std::io::stderr())
        .apply()
        .ok();
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    setup_logger(cli.verbose);

    let rules_dir = cli.rules.clone().unwrap_or_else(default_rules_dir);

    if cli.list_rules {
        let engine = LuaEngine::new()?;
        let rules = engine.list_rules(&rules_dir)?;
        if cli.json {
            let items: Vec<_> = rules
                .iter()
                .map(|r| serde_json::json!({
                    "id": r.id,
                    "name": r.name,
                    "description": r.description,
                    "weight": r.weight,
                }))
                .collect();
            println!("{}", serde_json::to_string_pretty(&items)?);
        } else {
            println!("Loaded {} rules from {}:", rules.len(), rules_dir.display());
            println!();
            for r in &rules {
                println!(
                    "  {:20} [w={:.1}] {}",
                    r.id, r.weight, r.description
                );
            }
        }
        return Ok(());
    }

    // Collect targets
    let targets = collect_targets(&cli)?;

    if targets.is_empty() {
        return Err(error::SniffError::General(
            "No targets specified. Use: ai_sniff <path>, --github <owner/repo>, or --batch <file>"
                .to_string(),
        ));
    }

    let gh_client = if cli.github {
        let token = cli
            .token
            .clone()
            .or_else(|| std::env::var("GITHUB_TOKEN").ok());
        Some(github::GitHubClient::new(token))
    } else {
        None
    };

    // Reuse single Lua engine across all targets (avoid repeated init/compile)
    let engine = LuaEngine::new()?;

    let mut all_reports = Vec::new();

    for target in &targets {
        let start = Instant::now();

        let scan = if cli.github {
            let client = gh_client.as_ref().unwrap();
            client.scan_repo(target)?
        } else {
            let path = PathBuf::from(target);
            if !path.is_dir() {
                log::error!("Not a directory: {}", target);
                continue;
            }
            scanner::scan_directory(&path)?
        };

        let ctx = context::build_lua_context(engine.lua(), &scan)?;
        let results = engine.run_rules(&rules_dir, ctx)?;
        let elapsed = start.elapsed();

        let code_lines: usize = scan.files.iter().filter(|f| f.is_code).map(|f| f.lines).sum();

        if cli.json {
            all_reports.push(build_json_report(target, &results, &scan, code_lines, elapsed));
        } else {
            print_report(target, &results, &scan, code_lines, elapsed);
        }
    }

    if cli.json {
        if all_reports.len() == 1 {
            println!("{}", serde_json::to_string_pretty(&all_reports[0])?);
        } else {
            println!("{}", serde_json::to_string_pretty(&all_reports)?);
        }
    }

    Ok(())
}

fn collect_targets(cli: &Cli) -> Result<Vec<String>> {
    let mut targets = Vec::new();

    // from --batch file
    if let Some(ref batch_file) = cli.batch {
        let content = std::fs::read_to_string(batch_file)?;
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                targets.push(trimmed.to_string());
            }
        }
    }

    // from positional arg
    if let Some(ref path) = cli.path {
        targets.push(path.clone());
    }

    Ok(targets)
}

fn build_json_report(
    target: &str,
    results: &[lua_engine::RuleResult],
    scan: &ScanResult,
    code_lines: usize,
    elapsed: std::time::Duration,
) -> JsonReport {
    JsonReport {
        path: target.to_string(),
        overall_score: compute_overall(results),
        rules: results
            .iter()
            .map(|r| JsonRule {
                id: r.id.clone(),
                name: r.name.clone(),
                score: r.score,
                detail: r.detail.clone(),
            })
            .collect(),
        stats: JsonStats {
            files: scan.files.len(),
            dirs: scan.dirs.len(),
            commits: scan.commits.len(),
            code_lines,
        },
        elapsed_ms: elapsed.as_millis(),
    }
}

fn compute_overall(results: &[lua_engine::RuleResult]) -> f64 {
    let mut total_weight = 0.0;
    let mut weighted_sum = 0.0;

    for r in results {
        if let Some(score) = r.score {
            total_weight += r.weight;
            weighted_sum += score * r.weight;
        }
    }

    if total_weight > 0.0 {
        (weighted_sum / total_weight).min(100.0)
    } else {
        0.0
    }
}

fn print_report(
    target: &str,
    results: &[lua_engine::RuleResult],
    scan: &ScanResult,
    code_lines: usize,
    elapsed: std::time::Duration,
) {
    let overall = compute_overall(results);

    println!();
    println!("  AI Sniff Report: {}", target);
    println!("  {}", "=".repeat(50));
    println!("  Overall AI probability: {:.0}/100", overall);
    println!();

    for r in results {
        match r.score {
            Some(s) => {
                println!(
                    "  [HIT] {:20} [{:5.1}] {}",
                    r.id,
                    s,
                    r.detail.as_deref().unwrap_or("")
                );
            }
            None => {
                println!("  [ - ] {:20} [  -- ] not triggered", r.id);
            }
        }
    }

    println!("  {}", "=".repeat(50));
    println!(
        "  Scanned: {} files, {} dirs, {} commits, {} code lines",
        scan.files.len(),
        scan.dirs.len(),
        scan.commits.len(),
        code_lines,
    );
    println!("  Elapsed: {:.2?}", elapsed);
    println!();
}
