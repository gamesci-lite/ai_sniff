# ai_sniff

基于 Rust + LuaJIT 热加载规则的 AI 生成代码特征检测工具，同时覆盖秘密泄露扫描。

## 为什么需要

AI 生成的仓库有明显指纹：膨胀的 README、过度工程化的目录结构、完美的 commit 信息、以及频繁泄露的 API Key。`ai_sniff` 将这些信号量化为一个综合评分。

## 特性

- **双模式**: 扫描本地目录或通过 GitHub API 在线检测（无需 clone）
- **批量扫描**: 输入 `owner/repo` 列表批量分析
- **LuaJIT 规则**: 新增/修改检测规则无需重新编译
- **秘密检测**: 类 GitGuardian 的凭证泄露扫描，内置误报过滤
- **JSON 输出**: 方便接入 CI/CD 或数据看板

## 安装

```bash
cargo install --path .
# 或
cargo build --release
cp target/release/ai_sniff /usr/local/bin/
```

将 `rules/` 目录放在二进制旁边，或用 `--rules` 指定路径。

## 使用

```bash
# 扫描本地仓库
ai_sniff /path/to/repo

# GitHub API 在线扫描（无需 clone）
ai_sniff --github owner/repo

# 批量扫描
ai_sniff --github --batch repos.txt

# JSON 输出
ai_sniff --github owner/repo --json

# 使用 GitHub PAT（批量推荐）
export GITHUB_TOKEN=ghp_xxx
ai_sniff --github --batch repos.txt

# 列出规则
ai_sniff --list-rules
```

## 内置规则

| 规则 | 权重 | 检测内容 |
|------|------|---------|
| `readme_bloat` | 1.0 | README 行数远超代码 |
| `over_comment` | 1.0 | 文档/配置与代码比例异常 |
| `over_engineer` | 1.2 | 目录数/文件数比例过高 |
| `perfect_commit` | 1.5 | commit 信息过度规范 |
| `defensive_code` | 0.8 | 错误处理/lint 配置过多 |
| `naming_verbose` | 0.8 | 文件命名过于冗长 |
| `secrets_exposed` | 2.0 | 凭证、API Key、私钥泄露 |

## 自定义规则

在 `rules/` 下新建 `.lua` 文件，导出 `{id, name, description, weight, check(ctx)}` 即可。`ctx` 包含文件列表、commit 历史、目录结构、可疑文件内容等全部扫描数据。

`_api.lua` 提供辅助函数：`clamp`、`tlen`、`filter_files`、`code_files`。

## GitHub API 频率限制

| 认证方式 | 限额 | 可扫 repo 数/h |
|---------|------|---------------|
| 未认证 | 60/h | ~15 |
| PAT | 5,000/h | ~1,250 |
| GitHub App | 15,000/h | ~3,750 |

每个 repo = 4 次 REST 调用 + 最多 20 次可疑文件内容拉取。
超限返回 HTTP 403，自动恢复，无账号处罚。

详见 [docs/github-rate-limit.md](docs/github-rate-limit.md)。

## License

MIT
