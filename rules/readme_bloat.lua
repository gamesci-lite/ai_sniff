-- readme_bloat: README is disproportionately large compared to code

return {
    id = "readme_bloat",
    name = "README Bloat",
    description = "README lines far exceed code lines — common in AI-generated repos",
    weight = 1.0,
    check = function(ctx)
        if not ctx.readme then return nil end

        local code_lines = math.max(ctx.code_total_lines, 1)
        local readme_lines = ctx.readme.lines
        local ratio = readme_lines / code_lines

        -- only flag if README is actually substantial
        if ratio > 0.3 and readme_lines > 80 then
            return {
                score = clamp(ratio * 40, 10, 100),
                detail = string.format(
                    "README %d lines vs code %d lines (ratio %.1f%%)",
                    readme_lines, code_lines, ratio * 100
                )
            }
        end
        return nil
    end
}
