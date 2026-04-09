# ai_sniff

Detect AI-generated code patterns and exposed secrets in GitHub repositories using a Rust engine with hot-reloadable LuaJIT rule scripts.

## Why

AI-generated repos have distinctive fingerprints: bloated READMEs, over-engineered directory structures, suspiciously perfect commit messages, and frequently leaked API keys. `ai_sniff` quantifies these signals into a single score.

## Features

- **Dual mode**: scan local directories or GitHub repos via API (no clone needed)
- **Batch scanning**: feed a list of `owner/repo` entries for bulk analysis
- **LuaJIT rules**: add/edit detection rules without recompiling
- **Secret detection**: GitGuardian-style credential leak scanning with false-positive filtering
- **JSON output**: pipe results into dashboards or CI pipelines

## Install

```bash
cargo install --path .
# or
cargo build --release
cp target/release/ai_sniff /usr/local/bin/
```

Copy the `rules/` directory next to the binary or use `--rules` to point elsewhere.

## Usage

```bash
# Scan a local repo
ai_sniff /path/to/repo

# Scan a GitHub repo (no clone)
ai_sniff --github owner/repo

# Batch scan from file
ai_sniff --github --batch repos.txt

# JSON output
ai_sniff --github owner/repo --json

# Use a GitHub PAT (recommended for batch)
export GITHUB_TOKEN=ghp_xxx
ai_sniff --github --batch repos.txt

# List loaded rules
ai_sniff --list-rules

# Custom rules directory
ai_sniff /path/to/repo --rules /my/rules/
```

### Batch file format

```
# one target per line, comments allowed
torvalds/linux
Significant-Gravitas/AutoGPT
langgenius/dify
```

## Built-in Rules

| Rule | Weight | What it detects |
|------|--------|-----------------|
| `readme_bloat` | 1.0 | README disproportionately large vs code |
| `over_comment` | 1.0 | Documentation/config ratio abnormally high |
| `over_engineer` | 1.2 | Too many directories for too few files |
| `perfect_commit` | 1.5 | Suspiciously uniform conventional commit messages |
| `defensive_code` | 0.8 | Excessive error-handling / lint config files |
| `naming_verbose` | 0.8 | File names averaging 25+ characters |
| `secrets_exposed` | 2.0 | Leaked credentials, API keys, private keys |

## Writing Custom Rules

Create a `.lua` file in the `rules/` directory:

```lua
return {
    id = "my_rule",
    name = "My Rule",
    description = "What this detects",
    weight = 1.0,
    check = function(ctx)
        -- ctx.files: array of {path, lines, size, ext, is_code, is_doc, is_config}
        -- ctx.commits: array of {message, author, timestamp}
        -- ctx.dir_structure: array of {path, depth, file_count}
        -- ctx.readme: {path, lines, size} or nil
        -- ctx.suspect_files: array of {path, content, reason}
        -- ctx.code_total_lines, ctx.doc_total_lines, ctx.dir_count, ...

        -- return nil if not triggered
        -- return {score = 0-100, detail = "explanation"} if triggered
        return nil
    end
}
```

Helper functions from `_api.lua`: `clamp(val, lo, hi)`, `tlen(t)`, `filter_files(files, pred)`, `code_files(ctx)`.

Files prefixed with `_` are loaded as helpers, not as rules.

## Output

```
  AI Sniff Report: owner/repo
  ==================================================
  Overall AI probability: 72/100

  [HIT] over_comment         [ 20.2] Doc+config 1949 lines vs code 995 lines (ratio 195.9%)
  [HIT] perfect_commit       [ 78.9] 83% conventional commits (83/100), 97% verbose
  [ - ] readme_bloat         [  -- ] not triggered
  [HIT] secrets_exposed      [100.0] 2 suspect + 0 template, 5 secret patterns
  ==================================================
  Scanned: 45 files, 12 dirs, 100 commits, 995 code lines
  Elapsed: 4.16s
```

## GitHub API Rate Limits

| Auth | Limit | Repos/hour |
|------|-------|------------|
| None | 60/h | ~15 |
| PAT | 5,000/h | ~1,250 |
| GitHub App | 15,000/h | ~3,750 |

Each repo = 4 REST API calls + up to 20 extra for suspect file content.
Exceeding limits returns HTTP 403 with auto-reset (no account penalties).

See [docs/github-rate-limit.md](docs/github-rate-limit.md) for details.

## License

MIT
