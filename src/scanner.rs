use std::collections::HashMap;
use std::path::Path;
use walkdir::WalkDir;

use crate::error::Result;

#[derive(Debug, Clone)]
pub struct FileInfo {
    pub path: String,
    pub lines: usize,
    pub size: u64,
    pub ext: String,
    pub is_code: bool,
    pub is_doc: bool,
    pub is_config: bool,
}

#[derive(Debug, Clone)]
pub struct DirInfo {
    pub path: String,
    pub depth: usize,
    pub file_count: usize,
}

#[derive(Debug, Clone)]
pub struct CommitInfo {
    pub message: String,
    pub author: String,
    pub timestamp: i64,
}

/// A file flagged as potentially containing secrets, with content loaded.
#[derive(Debug, Clone)]
pub struct SuspectFile {
    pub path: String,
    pub content: String,
    pub reason: String, // why it was flagged (filename pattern)
}

#[derive(Debug)]
pub struct ScanResult {
    pub files: Vec<FileInfo>,
    pub dirs: Vec<DirInfo>,
    pub commits: Vec<CommitInfo>,
    pub readme: Option<FileInfo>,
    pub suspect_files: Vec<SuspectFile>,
}

const CODE_EXTS: &[&str] = &[
    "rs", "py", "js", "ts", "jsx", "tsx", "go", "java", "c", "cpp", "h", "hpp",
    "cs", "rb", "php", "swift", "kt", "scala", "lua", "sh", "bash", "zsh",
    "r", "m", "mm", "dart", "zig", "nim", "ex", "exs", "erl", "hs", "ml",
    "vue", "svelte",
];

const DOC_EXTS: &[&str] = &["md", "rst", "txt", "adoc", "org", "tex"];

const CONFIG_EXTS: &[&str] = &[
    "toml", "yaml", "yml", "json", "xml", "ini", "cfg", "conf", "env",
    "lock", "editorconfig", "prettierrc", "eslintrc",
];

const SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "target", "dist", "build", "__pycache__",
    ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
    "vendor", ".bundle", "Pods",
];

/// File name patterns that indicate potential secret leakage.
const SUSPECT_NAMES: &[(&str, &str)] = &[
    (".env", "dotenv file"),
    (".env.local", "local dotenv"),
    (".env.production", "production dotenv"),
    (".env.development", "development dotenv"),
    (".env.staging", "staging dotenv"),
    ("credentials.json", "credentials file"),
    ("credentials.yaml", "credentials file"),
    ("credentials.yml", "credentials file"),
    ("service-account.json", "GCP service account"),
    ("serviceAccountKey.json", "Firebase service account"),
    ("key.json", "key file"),
    ("key.pem", "PEM private key"),
    ("id_rsa", "SSH private key"),
    ("id_ed25519", "SSH private key"),
    ("id_ecdsa", "SSH private key"),
    (".pem", "PEM certificate/key"),
    (".p12", "PKCS12 certificate"),
    (".pfx", "PFX certificate"),
    (".key", "private key file"),
    (".keystore", "Java keystore"),
    (".jks", "Java keystore"),
    ("secrets.json", "secrets file"),
    ("secrets.yaml", "secrets file"),
    ("secrets.yml", "secrets file"),
    ("secret.key", "secret key file"),
    (".htpasswd", "HTTP password file"),
    (".npmrc", "npm config (may contain token)"),
    (".pypirc", "PyPI config (may contain token)"),
    (".docker/config.json", "Docker config (may contain registry auth)"),
    (".kube/config", "Kubernetes config"),
    ("kubeconfig", "Kubernetes config"),
    ("terraform.tfvars", "Terraform variables (may contain secrets)"),
    (".terraform.tfstate", "Terraform state (contains infra secrets)"),
    ("wp-config.php", "WordPress config (DB credentials)"),
    ("database.yml", "database config"),
    ("config/database.yml", "Rails database config"),
    ("settings.py", "Django settings (may contain SECRET_KEY)"),
    ("local_settings.py", "Django local settings"),
];

/// Patterns in the file path (partial match).
const SUSPECT_PATH_PATTERNS: &[(&str, &str)] = &[
    ("aws/credentials", "AWS credentials"),
    (".aws/config", "AWS config"),
    (".ssh/", "SSH directory"),
    ("private_key", "private key"),
    ("privatekey", "private key"),
    ("secret_key", "secret key"),
    ("secretkey", "secret key"),
    ("access_token", "access token file"),
    ("auth_token", "auth token file"),
    ("api_key", "API key file"),
    ("apikey", "API key file"),
];

fn is_suspect_file(rel_path: &str) -> Option<&'static str> {
    let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let fname_lower = fname.to_lowercase();

    // exact filename match
    for (pattern, reason) in SUSPECT_NAMES {
        if fname_lower == *pattern || fname_lower.ends_with(pattern) {
            return Some(reason);
        }
    }

    // .env.* variants
    if fname_lower.starts_with(".env.") || fname_lower == ".env" {
        return Some("dotenv file");
    }

    // path pattern match
    let path_lower = rel_path.to_lowercase();
    for (pattern, reason) in SUSPECT_PATH_PATTERNS {
        if path_lower.contains(pattern) {
            return Some(reason);
        }
    }

    None
}

pub fn scan_directory(root: &Path) -> Result<ScanResult> {
    let mut files = Vec::new();
    let mut dir_file_counts: HashMap<String, usize> = HashMap::new();
    let mut dirs = Vec::new();
    let mut readme = None;
    let mut suspect_files = Vec::new();

    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !SKIP_DIRS.contains(&name.as_ref())
        })
    {
        let entry = entry?;
        let rel_path = entry.path().strip_prefix(root).unwrap_or(entry.path());
        let rel_str = rel_path.to_string_lossy().to_string();

        if entry.file_type().is_dir() {
            dirs.push(DirInfo {
                path: rel_str.clone(),
                depth: entry.depth(),
                file_count: 0,
            });
            continue;
        }

        if !entry.file_type().is_file() {
            continue;
        }

        let ext = rel_path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);

        // skip binary / large files
        if size > 1_000_000 {
            continue;
        }

        // Check suspect FIRST (filename only), then decide whether to read content
        let suspect_reason = is_suspect_file(&rel_str);
        let need_content = suspect_reason.is_some();

        // For non-suspect small files, estimate lines from size to avoid read
        let (lines, file_content) = if need_content || size < 100_000 {
            match std::fs::read_to_string(entry.path()) {
                Ok(content) => {
                    let l = content.lines().count();
                    (l, Some(content))
                }
                Err(_) => (0, None), // binary
            }
        } else {
            // large non-suspect file: estimate lines from size
            ((size / 45) as usize, None)
        };

        // capture suspect file content
        if let Some(reason) = suspect_reason {
            if let Some(ref content) = file_content {
                let capped = if content.len() > 10240 {
                    content[..10240].to_string()
                } else {
                    content.clone()
                };
                suspect_files.push(SuspectFile {
                    path: rel_str.clone(),
                    content: capped,
                    reason: reason.to_string(),
                });
            }
        }

        let is_code = CODE_EXTS.contains(&ext.as_str());
        let is_doc = DOC_EXTS.contains(&ext.as_str());
        let is_config = CONFIG_EXTS.contains(&ext.as_str());

        let info = FileInfo {
            path: rel_str.clone(),
            lines,
            size,
            ext: ext.clone(),
            is_code,
            is_doc,
            is_config,
        };

        // detect README
        let fname = entry.file_name().to_string_lossy().to_uppercase();
        if entry.depth() == 1 && fname.starts_with("README") {
            readme = Some(info.clone());
        }

        // count files per parent dir
        if let Some(parent) = rel_path.parent() {
            let parent_str = parent.to_string_lossy().to_string();
            *dir_file_counts.entry(parent_str).or_insert(0) += 1;
        }

        files.push(info);
    }

    // fill dir file counts
    for d in &mut dirs {
        if let Some(count) = dir_file_counts.get(&d.path) {
            d.file_count = *count;
        }
    }

    let commits = read_git_commits(root);

    Ok(ScanResult {
        files,
        dirs,
        commits,
        readme,
        suspect_files,
    })
}

fn read_git_commits(root: &Path) -> Vec<CommitInfo> {
    let repo = match git2::Repository::discover(root) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };

    let mut revwalk = match repo.revwalk() {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };

    if revwalk.push_head().is_err() {
        return Vec::new();
    }
    revwalk.simplify_first_parent().ok();

    let mut commits = Vec::new();
    for oid in revwalk.take(100).flatten() {
        if let Ok(commit) = repo.find_commit(oid) {
            commits.push(CommitInfo {
                message: commit.message().unwrap_or("").to_string(),
                author: commit.author().name().unwrap_or("").to_string(),
                timestamp: commit.time().seconds(),
            });
        }
    }
    commits
}
