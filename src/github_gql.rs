//! GitHub hybrid client — GraphQL for metadata + REST for file tree.
//!
//! Strategy: 2 requests total per repo (vs 4 in pure REST):
//!   1. GraphQL: commits (100) + README content + repo info → 1 point
//!   2. REST: /git/trees/{sha}?recursive=1 → 1 REST call
//! Then optional suspect file content fetches via batched GraphQL alias query.

#[allow(dead_code)]
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;

use crate::error::{Result, SniffError};
use crate::scanner::{CommitInfo, DirInfo, FileInfo, ScanResult, SuspectFile};

const GQL_ENDPOINT: &str = "https://api.github.com/graphql";
const REST_BASE: &str = "https://api.github.com";

/// GraphQL: fetch commits + readme + default branch (lightweight, 1 point).
const META_QUERY: &str = r#"
query($owner: String!, $repo: String!) {
  repository(owner: $owner, name: $repo) {
    defaultBranchRef { name target { oid } }
    readme: object(expression: "HEAD:README.md") {
      ... on Blob { text byteSize }
    }
    readmeLower: object(expression: "HEAD:readme.md") {
      ... on Blob { text byteSize }
    }
    ref100: defaultBranchRef {
      target {
        ... on Commit {
          history(first: 100) {
            nodes {
              message
              author { name }
            }
          }
        }
      }
    }
  }
}
"#;

pub struct GitHubGqlClient {
    client: Client,
    token: String,
}

// ── Response types ──────────────────────────────────────────────

#[derive(Deserialize)]
struct GqlResponse<T> {
    data: Option<T>,
    errors: Option<Vec<GqlError>>,
}

#[derive(Deserialize, Debug)]
struct GqlError {
    message: String,
}

#[derive(Deserialize)]
struct MetaData {
    repository: Option<MetaRepo>,
}

#[derive(Deserialize)]
struct MetaRepo {
    #[serde(rename = "defaultBranchRef")]
    default_branch_ref: Option<BranchRef>,
    readme: Option<BlobContent>,
    #[serde(rename = "readmeLower")]
    readme_lower: Option<BlobContent>,
    ref100: Option<Ref100>,
}

#[derive(Deserialize)]
struct BranchRef {
    #[allow(dead_code)]
    name: String,
    target: Option<TargetOid>,
}

#[derive(Deserialize)]
struct TargetOid {
    oid: Option<String>,
    history: Option<HistoryConnection>,
}

#[derive(Deserialize)]
struct Ref100 {
    target: Option<TargetOid>,
}

#[derive(Deserialize)]
struct HistoryConnection {
    nodes: Vec<CommitNode>,
}

#[derive(Deserialize)]
struct CommitNode {
    message: String,
    author: Option<AuthorNode>,
}

#[derive(Deserialize)]
struct AuthorNode {
    name: Option<String>,
}

#[derive(Deserialize)]
struct BlobContent {
    text: Option<String>,
    #[serde(rename = "byteSize")]
    byte_size: Option<u64>,
}

/// REST tree response
#[derive(Deserialize)]
struct RestTreeResponse {
    tree: Vec<RestTreeEntry>,
    truncated: bool,
}

#[derive(Deserialize)]
struct RestTreeEntry {
    path: String,
    #[serde(rename = "type")]
    entry_type: String,
    size: Option<u64>,
}

// ── Implementation ──────────────────────────────────────────────

impl GitHubGqlClient {
    pub fn new(token: String) -> Self {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("Failed to create HTTP client");
        Self { client, token }
    }

    /// Scan a repo: 1 GQL query (metadata) + 1 REST call (tree) + optional suspect fetches.
    pub async fn scan_repo(&self, owner_repo: &str) -> Result<ScanResult> {
        let (owner, repo) = parse_owner_repo(owner_repo)?;

        // Step 1: GraphQL — commits + readme + branch SHA (1 point)
        log::info!("[GQL] Fetching {}/{}...", owner, repo);
        let meta: MetaData = self
            .gql_request(
                META_QUERY,
                serde_json::json!({ "owner": owner, "repo": repo }),
            )
            .await?;

        let repository = meta
            .repository
            .ok_or_else(|| SniffError::General(format!("Repo {}/{} not found", owner, repo)))?;

        let branch_sha = repository
            .default_branch_ref
            .as_ref()
            .and_then(|b| b.target.as_ref())
            .and_then(|t| t.oid.clone())
            .unwrap_or_else(|| "HEAD".to_string());

        // Step 2: REST — recursive file tree (1 call, GitHub-optimized)
        log::info!("[REST] Fetching tree...");
        let tree = self.fetch_rest_tree(&owner, &repo, &branch_sha).await?;

        // Parse files + dirs from REST tree
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        let mut dir_file_counts: HashMap<String, usize> = HashMap::new();

        for entry in &tree.tree {
            if entry.path.starts_with(".git/")
                || entry.path.contains("node_modules/")
                || entry.path.contains("__pycache__/")
            {
                continue;
            }

            if entry.entry_type == "tree" {
                dirs.push(DirInfo {
                    path: entry.path.clone(),
                    depth: entry.path.matches('/').count() + 1,
                    file_count: 0,
                });
            } else if entry.entry_type == "blob" {
                let size = entry.size.unwrap_or(0);
                let ext = entry.path.rsplit('.').next().unwrap_or("").to_lowercase();
                let estimated_lines = if size > 0 { (size / 40).max(1) as usize } else { 0 };

                let parent = entry.path.rsplit_once('/').map(|p| p.0).unwrap_or("");
                *dir_file_counts.entry(parent.to_string()).or_insert(0) += 1;

                files.push(FileInfo {
                    path: entry.path.clone(),
                    lines: estimated_lines,
                    size,
                    ext: ext.clone(),
                    is_code: is_code_ext(&ext),
                    is_doc: is_doc_ext(&ext),
                    is_config: is_config_ext(&ext),
                });
            }
        }

        for d in &mut dirs {
            if let Some(count) = dir_file_counts.get(&d.path) {
                d.file_count = *count;
            }
        }

        if tree.truncated {
            log::warn!("File tree was truncated (repo too large)");
        }

        // Parse commits from GraphQL
        let commits: Vec<CommitInfo> = repository
            .ref100
            .and_then(|r| r.target)
            .and_then(|t| t.history)
            .map(|h| {
                h.nodes
                    .into_iter()
                    .map(|n| CommitInfo {
                        message: n.message,
                        author: n.author.and_then(|a| a.name).unwrap_or_default(),
                        timestamp: 0,
                    })
                    .collect()
            })
            .unwrap_or_default();

        // Parse README from GraphQL
        let readme = repository
            .readme
            .or(repository.readme_lower)
            .map(|b| {
                let text = b.text.unwrap_or_default();
                FileInfo {
                    lines: text.lines().count(),
                    size: b.byte_size.unwrap_or(0),
                    path: "README.md".to_string(),
                    ext: "md".to_string(),
                    is_code: false,
                    is_doc: true,
                    is_config: false,
                }
            });

        // Step 3: Fetch suspect file contents (batched GQL, 1 point)
        let suspect_paths = detect_suspect_paths(&files);
        let suspect_files = if !suspect_paths.is_empty() {
            log::info!("[GQL] Fetching {} suspect file(s)...", suspect_paths.len());
            self.fetch_suspect_contents(&owner, &repo, &suspect_paths)
                .await
        } else {
            Vec::new()
        };

        Ok(ScanResult {
            files,
            dirs,
            commits,
            readme,
            suspect_files,
        })
    }

    async fn gql_request<T: serde::de::DeserializeOwned>(
        &self,
        query: &str,
        variables: serde_json::Value,
    ) -> Result<T> {
        let body = serde_json::json!({ "query": query, "variables": variables });

        let resp = self
            .client
            .post(GQL_ENDPOINT)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("User-Agent", "ai_sniff/0.2.0")
            .json(&body)
            .send()
            .await
            .map_err(|e| SniffError::General(format!("GraphQL request failed: {}", e)))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(SniffError::General(format!("GraphQL HTTP {}: {}", status, text)));
        }

        let gql_resp: GqlResponse<T> = resp
            .json()
            .await
            .map_err(|e| SniffError::General(format!("GQL JSON parse: {}", e)))?;

        if let Some(errors) = gql_resp.errors {
            if !errors.is_empty() {
                let msgs: Vec<_> = errors.iter().map(|e| e.message.as_str()).collect();
                return Err(SniffError::General(format!("GQL errors: {}", msgs.join("; "))));
            }
        }

        gql_resp.data.ok_or_else(|| SniffError::General("GQL returned no data".into()))
    }

    async fn fetch_rest_tree(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
    ) -> Result<RestTreeResponse> {
        self.client
            .get(format!(
                "{}/repos/{}/{}/git/trees/{}?recursive=1",
                REST_BASE, owner, repo, sha
            ))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("User-Agent", "ai_sniff/0.2.0")
            .send()
            .await
            .map_err(|e| SniffError::General(format!("REST tree failed: {}", e)))?
            .error_for_status()
            .map_err(|e| SniffError::General(format!("REST tree error: {}", e)))?
            .json()
            .await
            .map_err(|e| SniffError::General(format!("REST tree JSON: {}", e)))
    }

    /// Fetch suspect file contents via batched GraphQL alias query (1 point).
    async fn fetch_suspect_contents(
        &self,
        owner: &str,
        repo: &str,
        suspects: &[(String, &'static str)],
    ) -> Vec<SuspectFile> {
        let mut aliases = Vec::new();
        for (i, (path, _)) in suspects.iter().enumerate() {
            let expr = format!("HEAD:{}", path);
            aliases.push(format!(
                r#"f{}: object(expression: "{}") {{ ... on Blob {{ text byteSize }} }}"#,
                i,
                expr.replace('"', r#"\""#)
            ));
        }

        let query = format!(
            r#"query($o: String!, $r: String!) {{ repository(owner: $o, name: $r) {{ {} }} }}"#,
            aliases.join(" ")
        );

        let body = serde_json::json!({
            "query": query,
            "variables": { "o": owner, "r": repo },
        });

        let resp = match self
            .client
            .post(GQL_ENDPOINT)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("User-Agent", "ai_sniff/0.2.0")
            .json(&body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                log::warn!("Suspect fetch failed: {}", e);
                return Vec::new();
            }
        };

        let json: serde_json::Value = match resp.json().await {
            Ok(j) => j,
            Err(_) => return Vec::new(),
        };

        let repo_data = match json.get("data").and_then(|d| d.get("repository")) {
            Some(r) => r,
            None => return Vec::new(),
        };

        let mut results = Vec::new();
        for (i, (path, reason)) in suspects.iter().enumerate() {
            let key = format!("f{}", i);
            if let Some(blob) = repo_data.get(&key) {
                if let Some(text) = blob.get("text").and_then(|t| t.as_str()) {
                    let capped = if text.len() > 10240 {
                        text[..10240].to_string()
                    } else {
                        text.to_string()
                    };
                    results.push(SuspectFile {
                        path: path.clone(),
                        content: capped,
                        reason: reason.to_string(),
                    });
                }
            }
        }
        results
    }
}

// ── Helpers ─────────────────────────────────────────────────────

fn parse_owner_repo(s: &str) -> Result<(String, String)> {
    let parts: Vec<&str> = s.splitn(2, '/').collect();
    if parts.len() != 2 {
        return Err(SniffError::General(format!("Invalid '{}', expected 'owner/repo'", s)));
    }
    Ok((parts[0].to_string(), parts[1].to_string()))
}

fn detect_suspect_paths(files: &[FileInfo]) -> Vec<(String, &'static str)> {
    let mut suspects = Vec::new();
    for f in files {
        if let Some(reason) = is_suspect_path(&f.path) {
            suspects.push((f.path.clone(), reason));
            if suspects.len() >= 20 {
                break;
            }
        }
    }
    suspects
}

fn is_suspect_path(path: &str) -> Option<&'static str> {
    let fname = path.rsplit('/').next().unwrap_or(path).to_lowercase();

    if fname == ".env" || fname.starts_with(".env.") {
        return Some("dotenv file");
    }

    let names: &[(&str, &str)] = &[
        ("credentials.json", "credentials"), ("credentials.yaml", "credentials"),
        ("service-account.json", "GCP service account"),
        ("serviceaccountkey.json", "Firebase service account"),
        ("key.json", "key file"), ("key.pem", "PEM private key"),
        ("id_rsa", "SSH private key"), ("id_ed25519", "SSH private key"),
        (".npmrc", "npm config"), (".pypirc", "PyPI config"),
        ("secrets.json", "secrets"), ("secrets.yaml", "secrets"),
        (".htpasswd", "HTTP password"), ("kubeconfig", "Kubernetes config"),
        ("terraform.tfvars", "Terraform vars"), ("wp-config.php", "WordPress config"),
        ("local_settings.py", "Django local settings"),
    ];

    for (p, r) in names {
        if fname == *p { return Some(r); }
    }

    let path_lower = path.to_lowercase();
    for (p, r) in &[
        ("aws/credentials", "AWS credentials"), (".ssh/", "SSH directory"),
        ("private_key", "private key"), ("secret_key", "secret key"),
        ("docker/config.json", "Docker config"), (".kube/config", "Kubernetes config"),
    ] {
        if path_lower.contains(p) { return Some(r); }
    }

    if fname.ends_with(".pem") || fname.ends_with(".key") || fname.ends_with(".p12")
        || fname.ends_with(".pfx") || fname.ends_with(".jks")
    {
        return Some("key/certificate file");
    }

    None
}

fn is_code_ext(ext: &str) -> bool {
    matches!(ext,
        "rs" | "py" | "js" | "ts" | "jsx" | "tsx" | "go" | "java" | "c" | "cpp" | "h"
        | "hpp" | "cs" | "rb" | "php" | "swift" | "kt" | "scala" | "lua" | "sh"
        | "bash" | "zsh" | "dart" | "zig" | "vue" | "svelte"
    )
}

fn is_doc_ext(ext: &str) -> bool {
    matches!(ext, "md" | "rst" | "txt" | "adoc" | "org" | "tex")
}

fn is_config_ext(ext: &str) -> bool {
    matches!(ext,
        "toml" | "yaml" | "yml" | "json" | "xml" | "ini" | "cfg" | "conf" | "env"
        | "lock" | "editorconfig" | "prettierrc" | "eslintrc"
    )
}
