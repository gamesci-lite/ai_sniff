-- perfect_commit: suspiciously perfect conventional commit messages

return {
    id = "perfect_commit",
    name = "Perfect Commits",
    description = "Commit messages are suspiciously uniform and perfectly formatted",
    weight = 1.5,
    check = function(ctx)
        local commits = ctx.commits
        if not commits or tlen(commits) < 5 then return nil end

        local total = tlen(commits)
        local conventional = 0
        local verbose_count = 0
        local emoji_count = 0

        -- conventional commit prefixes
        local prefixes = {
            "^feat[:(]", "^fix[:(]", "^docs[:(]", "^style[:(]",
            "^refactor[:(]", "^test[:(]", "^chore[:(]", "^build[:(]",
            "^ci[:(]", "^perf[:(]", "^revert[:(]",
        }

        for _, c in ipairs(commits) do
            local msg = c.message or ""
            local first_line = msg:match("^([^\n]*)")
            if not first_line then first_line = msg end

            -- check conventional format
            for _, p in ipairs(prefixes) do
                if first_line:lower():match(p) then
                    conventional = conventional + 1
                    break
                end
            end

            -- verbose commit messages (> 60 chars first line)
            if #first_line > 60 then
                verbose_count = verbose_count + 1
            end

            -- emoji in commit messages
            -- simple heuristic: non-ASCII at start
            if first_line:byte(1) and first_line:byte(1) > 127 then
                emoji_count = emoji_count + 1
            end
        end

        local conv_ratio = conventional / total
        local verbose_ratio = verbose_count / total
        local emoji_ratio = emoji_count / total

        -- AI repos: >80% conventional + verbose descriptions
        if conv_ratio > 0.7 then
            local score = clamp(conv_ratio * 60 + verbose_ratio * 30 + emoji_ratio * 20, 10, 100)
            return {
                score = score,
                detail = string.format(
                    "%.0f%% conventional commits (%d/%d), %.0f%% verbose, %.0f%% emoji",
                    conv_ratio * 100, conventional, total,
                    verbose_ratio * 100, emoji_ratio * 100
                )
            }
        end
        return nil
    end
}
