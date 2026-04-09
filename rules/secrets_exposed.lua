-- secrets_exposed: detect leaked secrets, credentials, and API keys
-- Two-layer detection:
--   Layer 1: suspect file existence (filename patterns like .env, credentials.json)
--   Layer 2: content scanning for secret patterns (API keys, tokens, passwords)
--
-- This is a GitGuardian-style check from the REVERSE perspective:
-- AI-generated repos frequently hardcode real credentials or forget to .gitignore secrets.

-- High-confidence secret patterns (regex-like Lua patterns)
-- Each entry: { pattern, description, high_entropy_required }
local SECRET_PATTERNS = {
    -- AWS
    { "AKIA[A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9]", "AWS Access Key ID" },
    { "aws_secret_access_key%s*[=:]%s*['\"]?[A-Za-z0-9/+=][A-Za-z0-9/+=][A-Za-z0-9/+=][A-Za-z0-9/+=]", "AWS Secret Access Key" },

    -- GitHub
    { "ghp_[A-Za-z0-9_]+", "GitHub Personal Access Token" },
    { "gho_[A-Za-z0-9_]+", "GitHub OAuth Token" },
    { "ghu_[A-Za-z0-9_]+", "GitHub User Token" },
    { "ghs_[A-Za-z0-9_]+", "GitHub Server Token" },
    { "ghr_[A-Za-z0-9_]+", "GitHub Refresh Token" },
    { "github_pat_[A-Za-z0-9_]+", "GitHub Fine-grained PAT" },

    -- GitLab
    { "glpat%-[A-Za-z0-9%-_]+", "GitLab Personal Access Token" },

    -- Slack
    { "xoxb%-[A-Za-z0-9%-]+", "Slack Bot Token" },
    { "xoxp%-[A-Za-z0-9%-]+", "Slack User Token" },
    { "xoxs%-[A-Za-z0-9%-]+", "Slack Session Token" },
    { "xoxa%-[A-Za-z0-9%-]+", "Slack App Token" },

    -- Stripe
    { "sk_live_[A-Za-z0-9]+", "Stripe Live Secret Key" },
    { "rk_live_[A-Za-z0-9]+", "Stripe Live Restricted Key" },
    { "pk_live_[A-Za-z0-9]+", "Stripe Live Publishable Key" },

    -- Google / GCP
    { "AIza[A-Za-z0-9%-_]+", "Google API Key" },

    -- Twilio
    { "SK[a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9][a-f0-9]", "Twilio API Key" },

    -- SendGrid
    { "SG%.[A-Za-z0-9%-_]+%.[A-Za-z0-9%-_]+", "SendGrid API Key" },

    -- npm
    { "npm_[A-Za-z0-9]+", "npm Access Token" },

    -- PyPI
    { "pypi%-[A-Za-z0-9%-_]+", "PyPI API Token" },

    -- Heroku
    { "heroku_api_key%s*[=:]%s*['\"]?[a-f0-9%-]+", "Heroku API Key" },

    -- Generic high-signal patterns
    { "-----BEGIN [A-Z ]+ PRIVATE KEY-----", "Private Key (PEM)" },
    { "-----BEGIN RSA PRIVATE KEY-----", "RSA Private Key" },
    { "-----BEGIN EC PRIVATE KEY-----", "EC Private Key" },
    { "-----BEGIN OPENSSH PRIVATE KEY-----", "OpenSSH Private Key" },

    -- Database connection strings
    { "postgres://[^%s]+:[^%s]+@", "PostgreSQL connection string with password" },
    { "mysql://[^%s]+:[^%s]+@", "MySQL connection string with password" },
    { "mongodb%+srv://[^%s]+:[^%s]+@", "MongoDB connection string with password" },
    { "redis://[^%s]*:[^%s]+@", "Redis connection string with password" },

    -- Generic password/secret assignments
    { "password%s*[=:]%s*['\"][^'\"]+['\"]", "hardcoded password" },
    { "passwd%s*[=:]%s*['\"][^'\"]+['\"]", "hardcoded password" },
    { "secret%s*[=:]%s*['\"][^'\"]+['\"]", "hardcoded secret" },
    { "api_key%s*[=:]%s*['\"][A-Za-z0-9]+['\"]", "hardcoded API key" },
    { "apikey%s*[=:]%s*['\"][A-Za-z0-9]+['\"]", "hardcoded API key" },
    { "access_token%s*[=:]%s*['\"][A-Za-z0-9]+['\"]", "hardcoded access token" },
    { "auth_token%s*[=:]%s*['\"][A-Za-z0-9]+['\"]", "hardcoded auth token" },
}

-- Patterns to EXCLUDE (false positives)
local IGNORE_PATTERNS = {
    "example", "sample", "placeholder", "your%-", "xxx", "changeme",
    "TODO", "FIXME", "INSERT", "REPLACE", "dummy", "test",
    "<your", "${", "{{", "process%.env",
}

--- Check if a matched value looks like a placeholder / example
local function is_false_positive(line)
    local lower = line:lower()
    for _, p in ipairs(IGNORE_PATTERNS) do
        if lower:match(p:lower()) then
            return true
        end
    end
    return false
end

--- Scan content string for secret patterns (optimized: string.find first, then extract line)
local function scan_content(content, path)
    local findings = {}
    for _, entry in ipairs(SECRET_PATTERNS) do
        local pattern = entry[1]
        local desc = entry[2]
        -- fast: check if pattern exists anywhere in content
        local pos = content:find(pattern)
        if pos then
            -- extract the line containing the match for false-positive check
            local line_start = content:sub(1, pos):find("[^\n]*$") or 1
            local line_end = content:find("\n", pos) or #content
            local line = content:sub(line_start, line_end - 1)
            if not is_false_positive(line) then
                local masked = line:sub(1, math.min(#line, 60))
                if #line > 60 then masked = masked .. "..." end
                findings[#findings + 1] = {
                    path = path,
                    type = desc,
                    preview = masked,
                }
            end
        end
    end
    return findings
end

return {
    id = "secrets_exposed",
    name = "Secrets Exposed",
    description = "Leaked credentials, API keys, or secret files committed to the repo",
    weight = 2.0, -- high weight: this is a security issue, not just an AI smell

    check = function(ctx)
        local findings = {}

        -- Layer 1: suspect file existence
        local suspect_count = ctx.suspect_file_count or 0
        local suspects = ctx.suspect_files

        -- Template/example files — lower severity (expected in repos)
        local template_suffixes = {
            ".example", ".template", ".default", ".sample", ".dist", ".bak",
        }

        local function is_template_file(path)
            local lower = path:lower()
            for _, suffix in ipairs(template_suffixes) do
                if lower:match(suffix .. "$") or lower:match(suffix .. "%.") then
                    return true
                end
            end
            return false
        end

        if suspect_count > 0 then
            for i = 1, suspect_count do
                local sf = suspects[i]
                if sf then
                    local is_tpl = is_template_file(sf.path)

                    -- record the file-level finding (downgrade templates)
                    findings[#findings + 1] = {
                        path = sf.path,
                        type = is_tpl
                            and "template file: " .. sf.reason
                            or "suspect file: " .. sf.reason,
                        preview = "(file exists in repo)",
                        is_template = is_tpl,
                    }

                    -- Layer 2: scan content for actual secrets
                    if sf.content and #sf.content > 0 then
                        local content_hits = scan_content(sf.content, sf.path)
                        for _, hit in ipairs(content_hits) do
                            hit.is_template = is_tpl
                            findings[#findings + 1] = hit
                        end
                    end
                end
            end
        end

        -- Layer 2 (extended): also check code files by name heuristics
        -- Files named config.py, settings.py etc. might contain secrets
        -- but we only have their metadata, not content (unless they're in suspect_files)
        -- so we just count them as structural signals
        local risky_configs = 0
        for _, f in ipairs(ctx.files) do
            local name = f.path:lower()
            if name:match("config%.py$") or name:match("settings%.py$")
                or name:match("config%.js$") or name:match("config%.ts$")
                or name:match("%.env%.") then
                -- these are only risky if they contain actual secrets
                -- since we can't read them all, just note their presence
                risky_configs = risky_configs + 1
            end
        end

        if #findings == 0 then
            return nil
        end

        -- Build detail string
        local secret_hits = 0    -- actual secret patterns in content
        local real_files = 0     -- non-template suspect files
        local template_files = 0 -- template/example files (lower risk)

        for _, f in ipairs(findings) do
            if f.type:match("^suspect file") then
                real_files = real_files + 1
            elseif f.type:match("^template file") then
                template_files = template_files + 1
            else
                -- content-level secret match
                if f.is_template then
                    -- secret in a template is low risk (usually placeholders)
                    -- but still worth noting
                else
                    secret_hits = secret_hits + 1
                end
            end
        end

        -- Scoring:
        --   real suspect file:   15 pts each
        --   template file:       3 pts each (low risk)
        --   actual secret match: 30 pts each (high risk)
        local score = clamp(
            real_files * 15 + template_files * 3 + secret_hits * 30,
            10, 100
        )

        -- build detail listing
        local lines = {}
        for i, f in ipairs(findings) do
            if i <= 10 then -- cap output
                lines[#lines + 1] = string.format("  [%s] %s", f.type, f.path)
            end
        end
        if #findings > 10 then
            lines[#lines + 1] = string.format("  ... and %d more", #findings - 10)
        end

        local summary = string.format(
            "%d suspect + %d template file(s), %d secret pattern(s):\n%s",
            real_files, template_files, secret_hits, table.concat(lines, "\n")
        )

        return {
            score = score,
            detail = summary,
        }
    end
}
