-- defensive_code: excessive error handling density
-- AI generates try-catch/except blocks at abnormally high rates

return {
    id = "defensive_code",
    name = "Defensive Code",
    description = "Excessive error handling density — AI over-wraps everything in try-catch",
    weight = 0.8,
    check = function(ctx)
        -- heuristic: count files whose names suggest error handling patterns
        -- Since we don't have file content, we use structural signals:
        -- 1. Dedicated error files ratio
        -- 2. Files with "error", "exception", "handler" in name

        local code = code_files(ctx)
        local total = tlen(code)
        if total < 3 then return nil end

        local error_files = 0
        local handler_files = 0
        for _, f in ipairs(code) do
            local name = f.path:lower()
            if name:match("error") or name:match("exception") or name:match("errors") then
                error_files = error_files + 1
            end
            if name:match("handler") or name:match("middleware") or name:match("interceptor") then
                handler_files = handler_files + 1
            end
        end

        -- also check: config files that hint at over-engineering
        -- (.eslintrc, .prettierrc, .editorconfig, etc.)
        local lint_configs = 0
        for _, f in ipairs(ctx.files) do
            local name = f.path:lower()
            if name:match("eslint") or name:match("prettier") or name:match("stylelint")
                or name:match("commitlint") or name:match("husky") or name:match("lint%-staged") then
                lint_configs = lint_configs + 1
            end
        end

        local err_ratio = (error_files + handler_files) / total
        local config_density = lint_configs / math.max(ctx.total_file_count, 1)

        if err_ratio > 0.15 or (lint_configs > 3 and total < 20) then
            local score = clamp(err_ratio * 200 + config_density * 150, 10, 100)
            return {
                score = score,
                detail = string.format(
                    "%d error/handler files in %d code files, %d lint configs",
                    error_files + handler_files, total, lint_configs
                )
            }
        end
        return nil
    end
}
