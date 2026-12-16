use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use mlua::{ChunkMode, Function, Lua, LuaOptions, StdLib, Table, Value};

use crate::{Flow, OwnerLookup};

/// One VM per router. Each file gets its own environment and persistent closure.
pub(super) struct Scripts {
    lua: Lua,
    functions: HashMap<PathBuf, Function>,
}

impl Scripts {
    pub fn new() -> Result<Self> {
        let libraries = StdLib::MATH | StdLib::STRING | StdLib::TABLE | StdLib::BIT | StdLib::JIT;
        let lua = Lua::new_with(libraries, LuaOptions::default())?;
        Ok(Self {
            lua,
            functions: HashMap::new(),
        })
    }

    pub fn load(
        &mut self,
        root: &Path,
        spec: &str,
        owner: &mut OwnerLookup,
    ) -> Result<(Function, String)> {
        let fields: Vec<_> = spec.split(',').map(str::trim).collect();
        let (path, target) = match fields.as_slice() {
            [path, target] => (*path, *target),
            [path, "uid", target] => {
                if *owner == OwnerLookup::None {
                    *owner = OwnerLookup::Uid;
                }
                (*path, *target)
            }
            [path, "process", target] => {
                *owner = OwnerLookup::Process;
                (*path, *target)
            }
            _ => anyhow::bail!("expected LUA,file[,uid|process],target"),
        };
        ensure!(
            !path.is_empty() && !target.is_empty(),
            "empty Lua file or target"
        );
        let path = root
            .join(path)
            .canonicalize()
            .context("cannot locate Lua route")?;
        if let Some(function) = self.functions.get(&path) {
            return Ok((function.clone(), target.to_owned()));
        }
        let source = std::fs::read_to_string(&path).context("cannot read Lua route")?;
        let env = self.lua.create_table()?;
        let globals = self.lua.globals();
        for key in [
            "assert", "error", "ipairs", "next", "pairs", "select", "tonumber", "tostring", "type",
            "unpack", "bit", "math", "string", "table",
        ] {
            env.set(key, globals.get::<Value>(key)?)?;
        }
        env.set(
            "jit_version",
            globals.get::<Table>("jit")?.get::<String>("version")?,
        )?;
        let function = self
            .lua
            .load(source)
            .set_mode(ChunkMode::Text)
            .set_environment(env)
            .eval::<Function>()
            .map_err(|_| anyhow::anyhow!("Lua route must load and return a function"))?;
        self.functions.insert(path, function.clone());
        Ok((function, target.to_owned()))
    }

    pub fn select(
        &self,
        function: &Function,
        flow: &Flow<'_>,
        target: &str,
    ) -> Result<Option<String>> {
        let ctx = flow.ctx;
        let metadata = self.lua.create_table_with_capacity(0, 11)?;
        metadata.set("host", ctx.host.as_str())?;
        metadata.set("ip", flow.ip.map(|ip| ip.to_string()))?;
        metadata.set("port", ctx.port)?;
        metadata.set("source_ip", ctx.source.ip().to_string())?;
        metadata.set("source_port", ctx.source.port())?;
        metadata.set("inbound", ctx.inbound.as_str())?;
        metadata.set("network", ctx.network.as_str())?;
        metadata.set("uid", flow.uid)?;
        metadata.set("process_name", flow.name)?;
        metadata.set(
            "process_path",
            ctx.process.as_ref().and_then(|path| path.to_str()),
        )?;
        let decision = function
            .call::<Value>(metadata)
            .map_err(|_| anyhow::anyhow!("Lua route failed"))?;
        match decision {
            Value::Nil | Value::Boolean(false) => Ok(None),
            Value::Boolean(true) => Ok(Some(target.to_owned())),
            Value::String(value) => {
                let name = value.to_str().context("invalid Lua target")?;
                ensure!(!name.trim().is_empty(), "empty Lua target");
                Ok(Some(name.to_owned()))
            }
            _ => anyhow::bail!("invalid Lua route result"),
        }
    }
}
