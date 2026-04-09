mod context;
mod error;
mod github;
mod github_gql;
mod lua_engine;
mod scanner;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use clap::Parser;
use futures::stream::{self, StreamExt};
use serde::Serialize;

use error::Result;
use lua_engine::LuaEngine;
use scanner::ScanResult;

#[derive(Parser)]
#[command(name = "ai_sniff", version, about = "Detect AI-generated code patterns using LuaJIT rules")]
struct Cli {
    /// Target: local path OR GitHub "owner/repo" (with --github)
    path: Option<String>,

    /// Scan GitHub repo(s) via API (no clone needed). Pass "owner/repo".
    #[arg(short, long)]
    github: bool,

    /// Batch scan: read targets from file (one per line). Combine with --github for remote batch.
    #[arg(short, long)]
    batch: Option<PathBuf>,

    /// GitHub personal access token (or set GITHUB_TOKEN env var)
    #[arg(long)]
    token: Option<String>,

    /// Use REST API instead of GraphQL (GraphQL is default when token is set)
    #[arg(long)]
    rest: bool,

    /// Concurrent scan limit for batch mode (default: 8)
    #[arg(short, long, default_value = "8")]
    concurrency: usize,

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

#[tokio::main]
async fn main() -> Result<()> {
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

    let targets = collect_targets(&cli)?;

    if targets.is_empty() {
        return Err(error::SniffError::General(
            "No targets. Use: ai_sniff <path>, --github owner/repo, or --batch <file>".to_string(),
        ));
    }

    let token = cli
        .token
        .clone()
        .or_else(|| std::env::var("GITHUB_TOKEN").ok());

    // Choose mode: GQL (default with token) vs REST vs local
    let use_gql = cli.github && !cli.rest && token.is_some();

    if cli.github && targets.len() > 1 {
        let mode = if use_gql { "GraphQL" } else { "REST" };
        log::info!(
            "Batch scanning {} targets ({}, concurrency={})",
            targets.len(),
            mode,
            cli.concurrency
        );
    }

    if cli.github {
        // Async path for GitHub scanning
        let all_reports = if use_gql {
            let client = Arc::new(github_gql::GitHubGqlClient::new(
                token.clone().unwrap(),
            ));
            scan_github_gql_batch(client, &targets, &rules_dir, cli.concurrency, cli.json)
                .await?
        } else {
            let client = Arc::new(github::GitHubClient::new(token.clone()));
            scan_github_rest_batch(client, &targets, &rules_dir, cli.concurrency, cli.json)
                .await?
        };

        if cli.json {
            if all_reports.len() == 1 {
                println!("{}", serde_json::to_string_pretty(&all_reports[0])?);
            } else {
                println!("{}", serde_json::to_string_pretty(&all_reports)?);
            }
        }
    } else {
        // Sync path for local scanning
        let engine = LuaEngine::new()?;
        let mut all_reports = Vec::new();

        for target in &targets {
            let start = Instant::now();
            let path = PathBuf::from(target);
            if !path.is_dir() {
                log::error!("Not a directory: {}", target);
                continue;
            }

            let scan = scanner::scan_directory(&path)?;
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
    }

    Ok(())
}

/// Batch scan using GraphQL client (async + concurrent).
async fn scan_github_gql_batch(
    client: Arc<github_gql::GitHubGqlClient>,
    targets: &[String],
    rules_dir: &PathBuf,
    concurrency: usize,
    json_mode: bool,
) -> Result<Vec<JsonReport>> {
    let rules_dir = rules_dir.clone();
    let reports: Vec<Option<(String, ScanResult, std::time::Duration)>> =
        stream::iter(targets.iter().cloned())
            .map(|target| {
                let client = client.clone();
                async move {
                    let start = Instant::now();
                    match client.scan_repo(&target).await {
                        Ok(scan) => Some((target, scan, start.elapsed())),
                        Err(e) => {
                            log::error!("[{}] {}", target, e);
                            None
                        }
                    }
                }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;

    process_scan_results(reports, &rules_dir, json_mode)
}

/// Batch scan using REST client (async tasks wrapping blocking calls).
async fn scan_github_rest_batch(
    client: Arc<github::GitHubClient>,
    targets: &[String],
    rules_dir: &PathBuf,
    concurrency: usize,
    json_mode: bool,
) -> Result<Vec<JsonReport>> {
    let rules_dir = rules_dir.clone();
    let sem = Arc::new(tokio::sync::Semaphore::new(concurrency));

    let mut handles = Vec::new();
    for target in targets {
        let client = client.clone();
        let target = target.clone();
        let permit = sem.clone().acquire_owned().await.unwrap();

        handles.push(tokio::task::spawn_blocking(move || {
            let start = Instant::now();
            let result = client.scan_repo(&target);
            drop(permit);
            match result {
                Ok(scan) => Some((target, scan, start.elapsed())),
                Err(e) => {
                    log::error!("[{}] {}", target, e);
                    None
                }
            }
        }));
    }

    let mut reports = Vec::new();
    for handle in handles {
        if let Ok(result) = handle.await {
            reports.push(result);
        }
    }

    process_scan_results(reports, &rules_dir, json_mode)
}

/// Run Lua rules on collected scan results and produce reports.
fn process_scan_results(
    results: Vec<Option<(String, ScanResult, std::time::Duration)>>,
    rules_dir: &PathBuf,
    json_mode: bool,
) -> Result<Vec<JsonReport>> {
    let engine = LuaEngine::new()?;
    let mut all_reports = Vec::new();

    for item in results.into_iter().flatten() {
        let (target, scan, elapsed) = item;
        let ctx = context::build_lua_context(engine.lua(), &scan)?;
        let rule_results = engine.run_rules(rules_dir, ctx)?;
        let code_lines: usize = scan.files.iter().filter(|f| f.is_code).map(|f| f.lines).sum();

        if json_mode {
            all_reports.push(build_json_report(
                &target,
                &rule_results,
                &scan,
                code_lines,
                elapsed,
            ));
        } else {
            print_report(&target, &rule_results, &scan, code_lines, elapsed);
        }
    }

    Ok(all_reports)
}

fn collect_targets(cli: &Cli) -> Result<Vec<String>> {
    let mut targets = Vec::new();

    if let Some(ref batch_file) = cli.batch {
        let content = std::fs::read_to_string(batch_file)?;
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                targets.push(trimmed.to_string());
            }
        }
    }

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
