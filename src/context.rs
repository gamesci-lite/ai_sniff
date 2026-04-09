use mlua::{Lua, Result as LuaResult, Value};

use crate::scanner::ScanResult;

/// Build a Lua table from ScanResult to pass into rule scripts.
pub fn build_lua_context(lua: &Lua, scan: &ScanResult) -> LuaResult<Value> {
    let ctx = lua.create_table()?;

    // files array
    let files_table = lua.create_table()?;
    for (i, f) in scan.files.iter().enumerate() {
        let ft = lua.create_table()?;
        ft.set("path", f.path.as_str())?;
        ft.set("lines", f.lines)?;
        ft.set("size", f.size)?;
        ft.set("ext", f.ext.as_str())?;
        ft.set("is_code", f.is_code)?;
        ft.set("is_doc", f.is_doc)?;
        ft.set("is_config", f.is_config)?;
        files_table.set(i + 1, ft)?;
    }
    ctx.set("files", files_table)?;

    // code_total_lines
    let code_total: usize = scan.files.iter().filter(|f| f.is_code).map(|f| f.lines).sum();
    ctx.set("code_total_lines", code_total)?;

    // doc_total_lines
    let doc_total: usize = scan.files.iter().filter(|f| f.is_doc).map(|f| f.lines).sum();
    ctx.set("doc_total_lines", doc_total)?;

    // file counts
    ctx.set("code_file_count", scan.files.iter().filter(|f| f.is_code).count())?;
    ctx.set("total_file_count", scan.files.len())?;

    // readme
    if let Some(ref rm) = scan.readme {
        let rt = lua.create_table()?;
        rt.set("path", rm.path.as_str())?;
        rt.set("lines", rm.lines)?;
        rt.set("size", rm.size)?;
        ctx.set("readme", rt)?;
    } else {
        ctx.set("readme", Value::Nil)?;
    }

    // dir_structure
    let dirs_table = lua.create_table()?;
    for (i, d) in scan.dirs.iter().enumerate() {
        let dt = lua.create_table()?;
        dt.set("path", d.path.as_str())?;
        dt.set("depth", d.depth)?;
        dt.set("file_count", d.file_count)?;
        dirs_table.set(i + 1, dt)?;
    }
    ctx.set("dir_structure", dirs_table)?;
    ctx.set("dir_count", scan.dirs.len())?;

    // commits
    let commits_table = lua.create_table()?;
    for (i, c) in scan.commits.iter().enumerate() {
        let ct = lua.create_table()?;
        ct.set("message", c.message.as_str())?;
        ct.set("author", c.author.as_str())?;
        ct.set("timestamp", c.timestamp)?;
        commits_table.set(i + 1, ct)?;
    }
    ctx.set("commits", commits_table)?;
    ctx.set("commit_count", scan.commits.len())?;

    // suspect_files: files flagged as potentially containing secrets
    let suspect_table = lua.create_table()?;
    for (i, sf) in scan.suspect_files.iter().enumerate() {
        let st = lua.create_table()?;
        st.set("path", sf.path.as_str())?;
        st.set("content", sf.content.as_str())?;
        st.set("reason", sf.reason.as_str())?;
        suspect_table.set(i + 1, st)?;
    }
    ctx.set("suspect_files", suspect_table)?;
    ctx.set("suspect_file_count", scan.suspect_files.len())?;

    Ok(Value::Table(ctx))
}
