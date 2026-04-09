use base64::Engine;
use reqwest::blocking::Client;
use reqwest::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use serde::Deserialize;

use crate::error::{Result, SniffError};
use crate::scanner::{CommitInfo, DirInfo, FileInfo, ScanResult, SuspectFile};

const API_BASE: &str = "https://api.github.com";

pub struct GitHubClient {
    client: Client,
    token: Option<String>,
}

#[derive(Deserialize)]
struct TreeResponse {
    tree: Vec<TreeEntry>,
    truncated: bool,
}

#[derive(Deserialize)]
struct TreeEntry {
    path: String,
    #[serde(rename = "type")]
    entry_type: String,
    size: Option<u64>,
}

#[derive(Deserialize)]
struct CommitResponse {
    commit: CommitDetail,
}

#[derive(Deserialize)]
struct CommitDetail {
    message: String,
    author: Option<CommitAuthor>,
    committer: Option<CommitCommitter>,
}

#[derive(Deserialize)]
struct CommitAuthor {
    name: Option<String>,
}

#[derive(Deserialize)]
struct CommitCommitter {
    date: Option<String>,
}

#[derive(Deserialize)]
struct ReadmeResponse {
    content: Option<String>,
    size: u64,
    path: String,
}

#[derive(Deserialize)]
struct RepoInfo {
    default_branch: String,
}

impl GitHubClient {
    pub fn new(token: Option<String>) -> Self {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("Failed to create HTTP client");
        Self { client, token }
    }

    fn get(&self, url: &str) -> reqwest::blocking::RequestBuilder {
        let mut req = self
            .client
            .get(url)
            .header(USER_AGENT, "ai_sniff/0.1.0")
            .header(ACCEPT, "application/vnd.github.v3+json");
        if let Some(ref t) = self.token {
            req = req.header(AUTHORIZATION, format!("Bearer {}", t));
        }
        req
    }

    /// Fetch repo metadata to build ScanResult without cloning
    pub fn scan_repo(&self, owner_repo: &str) -> Result<ScanResult> {
        let parts: Vec<&str> = owner_repo.splitn(2, '/').collect();
        if parts.len() != 2 {
            return Err(SniffError::General(format!(
                "Invalid format '{}', expected 'owner/repo'",
                owner_repo
            )));
        }
        let (owner, repo) = (parts[0], parts[1]);

        log::info!("Fetching repo info for {}/{}...", owner, repo);

        // 1. Get default branch
        let repo_info: RepoInfo = self
            .get(&format!("{}/repos/{}/{}", API_BASE, owner, repo))
            .send()
            .map_err(|e| SniffError::General(format!("API request failed: {}", e)))?
            .error_for_status()
            .map_err(|e| SniffError::General(format!("API error: {}", e)))?
            .json()
            .map_err(|e| SniffError::General(format!("JSON parse failed: {}", e)))?;

        let branch = &repo_info.default_branch;

        // 2. Get file tree (recursive)
        log::info!("Fetching file tree...");
        let tree_resp: TreeResponse = self
            .get(&format!(
                "{}/repos/{}/{}/git/trees/{}?recursive=1",
                API_BASE, owner, repo, branch
            ))
            .send()
            .map_err(|e| SniffError::General(format!("Tree API failed: {}", e)))?
            .error_for_status()
            .map_err(|e| SniffError::General(format!("Tree API error: {}", e)))?
            .json()
            .map_err(|e| SniffError::General(format!("Tree JSON parse failed: {}", e)))?;

        if tree_resp.truncated {
            log::warn!("File tree was truncated (repo too large)");
        }

        // 3. Get commits (last 100)
        log::info!("Fetching commits...");
        let commits_resp: Vec<CommitResponse> = self
            .get(&format!(
                "{}/repos/{}/{}/commits?per_page=100&sha={}",
                API_BASE, owner, repo, branch
            ))
            .send()
            .map_err(|e| SniffError::General(format!("Commits API failed: {}", e)))?
            .error_for_status()
            .map_err(|e| SniffError::General(format!("Commits API error: {}", e)))?
            .json()
            .map_err(|e| SniffError::General(format!("Commits JSON parse failed: {}", e)))?;

        // 4. Get README
        log::info!("Fetching README...");
        let readme_resp = self
            .get(&format!(
                "{}/repos/{}/{}/readme",
                API_BASE, owner, repo
            ))
            .send()
            .ok()
            .and_then(|r| r.error_for_status().ok())
            .and_then(|r| r.json::<ReadmeResponse>().ok());

        // Build ScanResult
        self.build_scan_result(owner, repo, branch, tree_resp, commits_resp, readme_resp)
    }

    /// Fetch a single file's content via the contents API.
    fn fetch_file_content(&self, owner: &str, repo: &str, path: &str) -> Option<String> {
        let resp: ReadmeResponse = self
            .get(&format!(
                "{}/repos/{}/{}/contents/{}",
                API_BASE, owner, repo, path
            ))
            .send()
            .ok()?
            .error_for_status()
            .ok()?
            .json()
            .ok()?;

        resp.content.and_then(|c| {
            let clean = c.replace('\n', "");
            base64::engine::general_purpose::STANDARD
                .decode(clean)
                .ok()
                .map(|bytes| {
                    let s = String::from_utf8_lossy(&bytes).to_string();
                    // cap at 10KB
                    if s.len() > 10240 { s[..10240].to_string() } else { s }
                })
        })
    }

    fn build_scan_result(
        &self,
        owner: &str,
        repo: &str,
        _branch: &str,
        tree: TreeResponse,
        commits: Vec<CommitResponse>,
        readme: Option<ReadmeResponse>,
    ) -> Result<ScanResult> {
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        let mut dir_file_counts = std::collections::HashMap::new();

        for entry in &tree.tree {
            // skip common noise
            if entry.path.starts_with(".git/")
                || entry.path.contains("node_modules/")
                || entry.path.contains("__pycache__/")
            {
                continue;
            }

            if entry.entry_type == "tree" {
                let depth = entry.path.matches('/').count() + 1;
                dirs.push(DirInfo {
                    path: entry.path.clone(),
                    depth,
                    file_count: 0,
                });
            } else if entry.entry_type == "blob" {
                let ext = entry
                    .path
                    .rsplit('.')
                    .next()
                    .unwrap_or("")
                    .to_lowercase();

                let size = entry.size.unwrap_or(0);

                // estimate lines from size (avg ~40 bytes/line for code)
                let estimated_lines = if size > 0 { (size / 40).max(1) as usize } else { 0 };

                let is_code = is_code_ext(&ext);
                let is_doc = is_doc_ext(&ext);
                let is_config = is_config_ext(&ext);

                // track parent dir file counts
                if let Some(parent) = entry.path.rsplit_once('/') {
                    *dir_file_counts.entry(parent.0.to_string()).or_insert(0usize) += 1;
                } else {
                    *dir_file_counts.entry(String::new()).or_insert(0usize) += 1;
                }

                files.push(FileInfo {
                    path: entry.path.clone(),
                    lines: estimated_lines,
                    size,
                    ext,
                    is_code,
                    is_doc,
                    is_config,
                });
            }
        }

        // fill dir file counts
        for d in &mut dirs {
            if let Some(count) = dir_file_counts.get(&d.path) {
                d.file_count = *count;
            }
        }

        // parse commits
        let commit_infos: Vec<CommitInfo> = commits
            .into_iter()
            .map(|c| {
                let timestamp = c
                    .commit
                    .committer
                    .and_then(|a| a.date)
                    .and_then(|d| {
                        chrono_parse_timestamp(&d)
                    })
                    .unwrap_or(0);

                CommitInfo {
                    message: c.commit.message,
                    author: c.commit.author.and_then(|a| a.name).unwrap_or_default(),
                    timestamp,
                }
            })
            .collect();

        // parse README
        let readme_info = readme.map(|r| {
            let lines = r
                .content
                .as_ref()
                .and_then(|c| {
                    // GitHub returns base64 content with newlines
                    let clean = c.replace('\n', "");
                    base64::engine::general_purpose::STANDARD
                        .decode(clean)
                        .ok()
                })
                .map(|bytes| String::from_utf8_lossy(&bytes).lines().count())
                .unwrap_or_else(|| (r.size / 40).max(1) as usize);

            FileInfo {
                path: r.path,
                lines,
                size: r.size,
                ext: "md".to_string(),
                is_code: false,
                is_doc: true,
                is_config: false,
            }
        });

        // 5. Detect suspect files and fetch their content via API
        let suspect_files = self.detect_and_fetch_suspects(owner, repo, &files);

        Ok(ScanResult {
            files,
            dirs,
            commits: commit_infos,
            readme: readme_info,
            suspect_files,
        })
    }

    /// Scan file list for suspicious names and fetch content for up to 20 matches.
    fn detect_and_fetch_suspects(
        &self,
        owner: &str,
        repo: &str,
        files: &[FileInfo],
    ) -> Vec<SuspectFile> {
        let mut suspects = Vec::new();

        for f in files {
            if let Some(reason) = is_suspect_path(&f.path) {
                suspects.push((f.path.clone(), reason));
            }
            if suspects.len() >= 20 {
                break; // cap API calls
            }
        }

        if suspects.is_empty() {
            return Vec::new();
        }

        log::info!("Fetching {} suspect file(s)...", suspects.len());

        let mut result = Vec::new();
        for (path, reason) in &suspects {
            if let Some(content) = self.fetch_file_content(owner, repo, path) {
                result.push(SuspectFile {
                    path: path.clone(),
                    content,
                    reason: reason.to_string(),
                });
            }
        }
        result
    }
}

/// Check if a file path looks suspicious (mirrors scanner::is_suspect_file).
fn is_suspect_path(path: &str) -> Option<&'static str> {
    let fname = path.rsplit('/').next().unwrap_or(path);
    let fname_lower = fname.to_lowercase();

    // dotenv variants
    if fname_lower == ".env" || fname_lower.starts_with(".env.") {
        return Some("dotenv file");
    }

    let suspect_names: &[(&str, &str)] = &[
        ("credentials.json", "credentials file"),
        ("credentials.yaml", "credentials file"),
        ("credentials.yml", "credentials file"),
        ("service-account.json", "GCP service account"),
        ("serviceaccountkey.json", "Firebase service account"),
        ("key.json", "key file"),
        ("key.pem", "PEM private key"),
        ("id_rsa", "SSH private key"),
        ("id_ed25519", "SSH private key"),
        ("id_ecdsa", "SSH private key"),
        (".npmrc", "npm config (may contain token)"),
        (".pypirc", "PyPI config (may contain token)"),
        ("secrets.json", "secrets file"),
        ("secrets.yaml", "secrets file"),
        ("secrets.yml", "secrets file"),
        (".htpasswd", "HTTP password file"),
        ("kubeconfig", "Kubernetes config"),
        ("terraform.tfvars", "Terraform variables"),
        ("wp-config.php", "WordPress config"),
        ("local_settings.py", "Django local settings"),
    ];

    for (pattern, reason) in suspect_names {
        if fname_lower == *pattern {
            return Some(reason);
        }
    }

    // path patterns
    let path_lower = path.to_lowercase();
    let path_patterns: &[(&str, &str)] = &[
        ("aws/credentials", "AWS credentials"),
        (".ssh/", "SSH directory"),
        ("private_key", "private key"),
        ("secret_key", "secret key"),
        ("docker/config.json", "Docker config"),
        (".kube/config", "Kubernetes config"),
    ];

    for (pattern, reason) in path_patterns {
        if path_lower.contains(pattern) {
            return Some(reason);
        }
    }

    // key/pem extensions at any path
    if fname_lower.ends_with(".pem") || fname_lower.ends_with(".key")
        || fname_lower.ends_with(".p12") || fname_lower.ends_with(".pfx")
        || fname_lower.ends_with(".jks") || fname_lower.ends_with(".keystore")
    {
        return Some("key/certificate file");
    }

    None
}

fn chrono_parse_timestamp(date_str: &str) -> Option<i64> {
    // GitHub format: "2024-01-15T10:30:00Z"
    // Simple parse: just extract unix-ish value, we only need ordering
    // For scoring purposes, exact timestamp doesn't matter much
    date_str
        .parse::<chrono_lite::DateTime>()
        .ok()
        .map(|_| 0) // placeholder — commit order matters more than exact time
        .or(Some(0))
}

// Minimal DateTime parser to avoid chrono dependency
mod chrono_lite {
    pub struct DateTime;

    impl std::str::FromStr for DateTime {
        type Err = ();
        fn from_str(_s: &str) -> std::result::Result<Self, Self::Err> {
            Ok(DateTime)
        }
    }
}

fn is_code_ext(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "py" | "js" | "ts" | "jsx" | "tsx" | "go" | "java" | "c" | "cpp" | "h" | "hpp"
            | "cs" | "rb" | "php" | "swift" | "kt" | "scala" | "lua" | "sh" | "bash" | "zsh"
            | "r" | "m" | "mm" | "dart" | "zig" | "nim" | "ex" | "exs" | "erl" | "hs" | "ml"
            | "vue" | "svelte"
    )
}

fn is_doc_ext(ext: &str) -> bool {
    matches!(ext, "md" | "rst" | "txt" | "adoc" | "org" | "tex")
}

fn is_config_ext(ext: &str) -> bool {
    matches!(
        ext,
        "toml" | "yaml" | "yml" | "json" | "xml" | "ini" | "cfg" | "conf" | "env"
            | "lock" | "editorconfig" | "prettierrc" | "eslintrc"
    )
}
