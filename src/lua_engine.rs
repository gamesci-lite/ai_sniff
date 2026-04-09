use std::path::Path;

use mlua::{Function, Lua, Value};

use crate::error::{Result, SniffError};

#[derive(Debug)]
pub struct RuleResult {
    pub id: String,
    pub name: String,
    pub description: String,
    pub weight: f64,
    pub score: Option<f64>,
    pub detail: Option<String>,
}

pub struct LuaEngine {
    lua: Lua,
}

impl LuaEngine {
    pub fn new() -> Result<Self> {
        let lua = Lua::new();
        Ok(Self { lua })
    }

    pub fn lua(&self) -> &Lua {
        &self.lua
    }

    /// Load API helper into the Lua state
    pub fn load_api(&self, rules_dir: &Path) -> Result<()> {
        let api_path = rules_dir.join("_api.lua");
        if api_path.exists() {
            let code = std::fs::read_to_string(&api_path)?;
            self.lua.load(&code).set_name("_api.lua").exec()?;
        }
        Ok(())
    }

    /// Discover all rule files (skip _ prefixed)
    pub fn discover_rules(rules_dir: &Path) -> Result<Vec<std::path::PathBuf>> {
        let mut rules = Vec::new();
        if !rules_dir.is_dir() {
            return Err(SniffError::General(format!(
                "Rules directory not found: {}",
                rules_dir.display()
            )));
        }
        for entry in std::fs::read_dir(rules_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().map(|e| e == "lua").unwrap_or(false) {
                let fname = path.file_name().unwrap().to_string_lossy();
                if !fname.starts_with('_') {
                    rules.push(path);
                }
            }
        }
        rules.sort();
        Ok(rules)
    }

    /// List all rules (load metadata only)
    pub fn list_rules(&self, rules_dir: &Path) -> Result<Vec<RuleResult>> {
        self.load_api(rules_dir)?;
        let rule_files = Self::discover_rules(rules_dir)?;
        let mut results = Vec::new();

        for path in &rule_files {
            let code = std::fs::read_to_string(path)?;
            let fname = path.file_name().unwrap().to_string_lossy();
            let rule_table: mlua::Table = self
                .lua
                .load(&code)
                .set_name(fname.as_ref())
                .eval()?;

            results.push(RuleResult {
                id: rule_table.get::<String>("id")?,
                name: rule_table.get::<String>("name")?,
                description: rule_table.get::<String>("description")?,
                weight: rule_table.get::<f64>("weight").unwrap_or(1.0),
                score: None,
                detail: None,
            });
        }

        Ok(results)
    }

    /// Run all rules against the context
    pub fn run_rules(
        &self,
        rules_dir: &Path,
        ctx: Value,
    ) -> Result<Vec<RuleResult>> {
        self.load_api(rules_dir)?;
        let rule_files = Self::discover_rules(rules_dir)?;
        let mut results = Vec::new();

        for path in &rule_files {
            let code = std::fs::read_to_string(path)?;
            let fname = path.file_name().unwrap().to_string_lossy();

            let rule_table: mlua::Table = self
                .lua
                .load(&code)
                .set_name(fname.as_ref())
                .eval()?;

            let id: String = rule_table.get("id")?;
            let name: String = rule_table.get("name")?;
            let description: String = rule_table.get("description")?;
            let weight: f64 = rule_table.get::<f64>("weight").unwrap_or(1.0);

            let check_fn: Function = rule_table.get("check")?;
            let ret: Value = check_fn.call(ctx.clone())?;

            let (score, detail) = match ret {
                Value::Table(t) => {
                    let s: f64 = t.get("score").unwrap_or(0.0);
                    let d: String = t.get("detail").unwrap_or_default();
                    (Some(s), Some(d))
                }
                _ => (None, None),
            };

            log::debug!("[{}] score={:?}", id, score);

            results.push(RuleResult {
                id,
                name,
                description,
                weight,
                score,
                detail,
            });
        }

        Ok(results)
    }
}
