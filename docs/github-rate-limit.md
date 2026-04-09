# GitHub API Rate Limit 指南

> 最后验证: 2026-04-09 | 数据来源: GitHub API 实测 + 官方文档

## 一、REST API 限额（ai_sniff 当前使用）

| 身份 | core (REST) | search | 每 repo 消耗 | 估算上限 |
|------|------------|--------|-------------|---------|
| 未认证 | 60/h | 10/h | 4 次 | ~15 repos/h |
| PAT 认证 | 5,000/h | 30/h | 4 次 | ~1,250 repos/h |
| GitHub App | 15,000/h | 30/h | 4 次 | ~3,750 repos/h |

**ai_sniff 每个 repo 的 4 次 API 调用：**

1. `GET /repos/{owner}/{repo}` — 获取默认分支
2. `GET /repos/.../git/trees/{branch}?recursive=1` — 递归文件树
3. `GET /repos/.../commits?per_page=100` — 最近 100 条 commit
4. `GET /repos/.../readme` — README 内容(base64)

## 二、GraphQL API 限额

GraphQL **不是按请求次数计费，而是按 point（点数）计费**。

| 身份 | 点数/h | 点数/min 上限 |
|------|-------|-------------|
| 未认证 | 0（禁用） | — |
| PAT / OAuth | 5,000/h | 2,000/min |
| GitHub Enterprise Cloud 的 GitHub App | 10,000/h | 2,000/min |

### Point 计算规则

每次 GraphQL 查询的 point 消耗 = 所有 connection 请求数之和（最低 1 point）。

**举例：** 查询 100 个 repo，每个 repo 取 50 个 issue，每个 issue 取 60 个 label：

```
repositories: 1 次连接 (viewer → repos)
issues:       100 次连接 (每个 repo → issues)
labels:       5,000 次连接 (每个 issue → labels)
总计:         1 + 100 + 5,000 = 5,101 points
```

### Node 限制

单次查询不能超过 **500,000 个 node**。`first`/`last` 参数值范围 1-100。

### 查询当前状态

```graphql
{ rateLimit { limit remaining resetAt nodeCount } }
```

```bash
gh api graphql -f query='{ rateLimit { limit remaining resetAt nodeCount } }'
```

### 官方文档

- REST: https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
- GraphQL: https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api

## 三、超限后果

**没有惩罚机制，只有临时限流：**

| 场景 | 表现 | 恢复方式 |
|------|------|---------|
| Primary rate limit 耗尽 | REST: `HTTP 403`，GraphQL: 返回 200 但带 error | 等到 `X-RateLimit-Reset` 时间戳（通常 < 1h） |
| Secondary rate limit（滥用检测） | `HTTP 403` + `Retry-After` header | 等待 `Retry-After` 秒数（通常几分钟） |
| 持续高频滥用 | 临时封禁 IP/Token（极少触发） | 等待自动解封，通常 < 1h |

**不会：** 封号 / 永久降级 / 黑名单 / 扣费

### Secondary Rate Limit 触发条件

- REST: 超过 900 points/min
- GraphQL: 超过 2,000 points/min
- CPU 时间: 超过 90s/60s（GraphQL 上限 60s/60s）
- 单次请求超时: 10s

## 四、ai_sniff 最佳实践

### 1. 始终使用 PAT 认证

```bash
# 方式一: 环境变量 (推荐)
export GITHUB_TOKEN=ghp_xxxxxxxxxxxx

# 方式二: 命令行参数
ai_sniff --github owner/repo --token ghp_xxxxxxxxxxxx
```

未认证只有 60 次/h，基本不可用于批量场景。

### 2. 批量扫描控速建议

| 规模 | 建议 |
|------|------|
| < 50 repos | 直接跑，无需任何处理 |
| 50-500 repos | 加 `--token`，一次跑完没问题 |
| 500-1200 repos | 加 `--token`，接近上限，注意观察 |
| > 1200 repos | 分批跑，每批 1000，间隔 1h；或使用 GitHub App（15,000/h） |

### 3. 遇到 403 时

```
HTTP 403 + "API rate limit exceeded"
```

- 查看 `X-RateLimit-Reset` header 获取重置时间
- 等待后重试，不要持续请求（会触发 secondary limit）

### 4. 高级优化方向（TODO）

- **GraphQL 模式**: 用 1 次 GraphQL 查询替代 4 次 REST，1 point 拿到文件树+commits+README
- **条件请求**: 使用 `If-None-Match` / `ETag`，304 响应不计入限额
- **并发控制**: 添加 `--concurrency N` 参数 + 自动 429 退避
