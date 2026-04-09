-- naming_verbose: file and directory names are unusually long and descriptive
-- AI tends to use extremely verbose naming like "user_authentication_service_handler.py"

return {
    id = "naming_verbose",
    name = "Verbose Naming",
    description = "File/directory names are unusually verbose — AI over-describes everything",
    weight = 0.8,
    check = function(ctx)
        local code = code_files(ctx)
        local total = tlen(code)
        if total < 3 then return nil end

        local total_name_len = 0
        local long_names = 0
        local segment_total = 0

        for _, f in ipairs(code) do
            -- get filename only (last component)
            local name = f.path:match("([^/]+)$") or f.path
            -- remove extension
            name = name:match("(.+)%.") or name

            total_name_len = total_name_len + #name

            if #name > 30 then
                long_names = long_names + 1
            end

            -- count segments (words separated by _ or -)
            local segs = 0
            for _ in name:gmatch("[^_%-]+") do
                segs = segs + 1
            end
            segment_total = segment_total + segs
        end

        local avg_len = total_name_len / total
        local avg_segs = segment_total / total
        local long_ratio = long_names / total

        -- AI repos: avg name length > 20 or avg segments > 3
        if avg_len > 18 or avg_segs > 3.5 or long_ratio > 0.3 then
            local score = clamp(
                (avg_len - 12) * 4 + (avg_segs - 2) * 15 + long_ratio * 60,
                10, 100
            )
            return {
                score = score,
                detail = string.format(
                    "Avg name length %.1f chars, %.1f segments, %d/%d long names",
                    avg_len, avg_segs, long_names, total
                )
            }
        end
        return nil
    end
}
