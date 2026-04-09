-- over_comment: doc/comment lines are disproportionately high

return {
    id = "over_comment",
    name = "Over-Documentation",
    description = "Documentation/comment ratio is unusually high — AI tends to over-document",
    weight = 1.0,
    check = function(ctx)
        local code_lines = math.max(ctx.code_total_lines, 1)
        local doc_lines = ctx.doc_total_lines or 0

        -- also count config files that are often boilerplate in AI repos
        local config_lines = 0
        for _, f in ipairs(ctx.files) do
            if f.is_config then
                config_lines = config_lines + f.lines
            end
        end

        local non_code = doc_lines + config_lines
        local ratio = non_code / code_lines

        if ratio > 0.4 and non_code > 50 then
            return {
                score = clamp(ratio * 50, 15, 100),
                detail = string.format(
                    "Doc+config %d lines vs code %d lines (ratio %.1f%%)",
                    non_code, code_lines, ratio * 100
                )
            }
        end
        return nil
    end
}
