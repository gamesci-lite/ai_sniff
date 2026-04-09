-- over_engineer: too many directories for too few files (over-structured)

return {
    id = "over_engineer",
    name = "Over-Engineering",
    description = "Directory/file ratio is abnormally high — AI loves deep nesting",
    weight = 1.2,
    check = function(ctx)
        local total_files = ctx.total_file_count or 0
        local total_dirs = ctx.dir_count or 0

        if total_files < 5 then return nil end

        local ratio = total_dirs / math.max(total_files, 1)

        -- also check: many dirs with only 1-2 files
        local sparse_dirs = 0
        for _, d in ipairs(ctx.dir_structure) do
            if d.file_count >= 1 and d.file_count <= 2 and d.depth > 1 then
                sparse_dirs = sparse_dirs + 1
            end
        end

        local sparse_ratio = sparse_dirs / math.max(total_dirs, 1)

        if ratio > 0.6 and total_files < 40 then
            local score = clamp(ratio * 60 + sparse_ratio * 30, 10, 100)
            return {
                score = score,
                detail = string.format(
                    "%d dirs / %d files (ratio %.2f), %d sparse dirs (%.0f%%)",
                    total_dirs, total_files, ratio, sparse_dirs, sparse_ratio * 100
                )
            }
        end
        return nil
    end
}
