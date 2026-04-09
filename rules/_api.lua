-- _api.lua: shared helpers for rule scripts

--- Clamp a value between min and max
function clamp(val, lo, hi)
    if val < lo then return lo end
    if val > hi then return hi end
    return val
end

--- Count items in a table (array part)
function tlen(t)
    if not t then return 0 end
    local n = 0
    for _ in ipairs(t) do n = n + 1 end
    return n
end

--- Filter files by predicate
function filter_files(files, pred)
    local out = {}
    for _, f in ipairs(files) do
        if pred(f) then
            out[#out + 1] = f
        end
    end
    return out
end

--- Get all code files
function code_files(ctx)
    return filter_files(ctx.files, function(f) return f.is_code end)
end

--- Read file content (from path relative to scanned repo)
-- Note: file content is NOT passed in ctx for performance.
-- Rules that need content should use ctx.files[i].lines / size for heuristics.

--- Simple pattern match counter in a string
function count_pattern(str, pattern)
    local n = 0
    for _ in string.gmatch(str, pattern) do
        n = n + 1
    end
    return n
end
