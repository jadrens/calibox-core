use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, Result, ensure};
use calibox_sniffer::Protocol;
use mlua::{ChunkMode, Function, HookTriggers, Lua, LuaOptions, StdLib, Table, Value, VmState};

use crate::{Flow, OwnerLookup};

const INSTRUCTION_STEP: u32 = 1_000;
const INSTRUCTION_BUDGET: u64 = 200_000;
const MEMORY_LIMIT_BYTES: usize = 8 * 1024 * 1024;

/// One VM per router. Each file gets its own environment and persistent closure.
pub(super) struct Scripts {
    lua: Lua,
    functions: HashMap<PathBuf, Function>,
    budget: Arc<AtomicU64>,
    call_lock: Mutex<()>,
}

impl Scripts {
    pub fn new() -> Result<Self> {
        let libraries = StdLib::MATH | StdLib::STRING | StdLib::TABLE | StdLib::BIT | StdLib::JIT;
        let lua = Lua::new_with(libraries, LuaOptions::default())?;
        // Disable JIT compilation so instruction hooks enforce execution budgets inside hot loops.
        let jit_version = lua
            .globals()
            .get::<Table>("jit")
            .and_then(|jit| jit.get::<String>("version"))
            .unwrap_or_else(|_| "Lua".to_owned());
        lua.load("if jit and jit.off then jit.off() end")
            .exec()
            .context("disable LuaJIT compilation")?;
        // Store sanitized jit version on a hidden registry/global string before stripping `jit` from user scripts.
        lua.set_memory_limit(MEMORY_LIMIT_BYTES)
            .context("set Lua memory limit")?;
        let budget = Arc::new(AtomicU64::new(INSTRUCTION_BUDGET));
        let counter = budget.clone();
        lua.set_hook(
            HookTriggers::new().every_nth_instruction(INSTRUCTION_STEP),
            move |_, _| {
                if counter
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                        left.checked_sub(u64::from(INSTRUCTION_STEP))
                    })
                    .is_err()
                {
                    Err(mlua::Error::runtime("Lua route instruction limit exceeded"))
                } else {
                    Ok(VmState::Continue)
                }
            },
        )?;
        let _ = lua.globals().set("_CALI_JIT_VERSION", jit_version);
        Ok(Self {
            lua,
            functions: HashMap::new(),
            budget,
            call_lock: Mutex::new(()),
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
                owner.uid = true;
                (*path, *target)
            }
            [path, "process", target] => {
                owner.process = true;
                owner.uid = true;
                (*path, *target)
            }
            _ => anyhow::bail!("expected LUA,file[,uid|process],target"),
        };
        ensure!(
            !path.is_empty() && !target.is_empty(),
            "empty Lua file or target"
        );
        let canonical_root = root.canonicalize().context("cannot locate Lua root")?;
        let path = canonical_root
            .join(path)
            .canonicalize()
            .context("cannot locate Lua route")?;
        ensure!(
            path.starts_with(&canonical_root),
            "Lua route escapes data-dir"
        );
        if let Some(function) = self.functions.get(&path) {
            return Ok((function.clone(), target.to_owned()));
        }
        let source = std::fs::read_to_string(&path).context("cannot read Lua route")?;
        let env = self.lua.create_table()?;
        let globals = self.lua.globals();
        for key in [
            "assert", "error", "ipairs", "next", "pairs", "select", "tonumber", "tostring", "type",
            "unpack",
        ] {
            env.set(key, globals.get::<Value>(key)?)?;
        }
        for key in ["bit", "math", "string", "table"] {
            let src: Table = globals.get(key)?;
            let copy = self.lua.create_table()?;
            for pair in src.pairs::<Value, Value>() {
                let (k, v) = pair?;
                copy.set(k, v)?;
            }
            env.set(key, copy)?;
        }
        env.set("jit_version", globals.get::<String>("_CALI_JIT_VERSION")?)?;
        self.budget.store(INSTRUCTION_BUDGET, Ordering::Relaxed);
        let function = self
            .lua
            .load(source)
            .set_mode(ChunkMode::Text)
            .set_environment(env)
            .eval::<Function>()
            .map_err(|_| anyhow::anyhow!("Lua route load failed"))?;
        self.functions.insert(path, function.clone());
        Ok((function, target.to_owned()))
    }

    pub fn select(
        &self,
        function: &Function,
        flow: &Flow<'_>,
        target: &str,
    ) -> Result<Option<String>> {
        let _guard = self.call_lock.lock().unwrap_or_else(|e| e.into_inner());
        let ctx = flow.ctx;
        let metadata = self.lua.create_table_with_capacity(0, 20)?;
        metadata.set("host", flow.host)?;
        metadata.set("ip", flow.ip.map(|ip| ip.to_string()))?;
        metadata.set("port", ctx.port)?;
        metadata.set("source_ip", ctx.source.ip().to_canonical().to_string())?;
        metadata.set("source_port", ctx.source.port())?;
        metadata.set("inbound", ctx.inbound.as_str())?;
        metadata.set("user", ctx.user.as_deref())?;
        metadata.set("user_id", ctx.user_id.as_deref())?;
        metadata.set("network", ctx.network.as_str())?;
        metadata.set("uid", flow.owner.uid)?;
        metadata.set("gid", ctx.origin.gid.or(flow.owner.gid))?;
        metadata.set("in_port", ctx.origin.port)?;
        metadata.set("in_interface", ctx.origin.interface.as_deref())?;
        metadata.set("dscp", ctx.origin.dscp)?;
        metadata.set("in_mark", ctx.origin.label.as_deref())?;
        metadata.set("fwmark", ctx.origin.mark.or(flow.owner.mark))?;
        metadata.set("protocol", flow.protocol.first().map(Protocol::as_str))?;
        metadata.set("process_name", flow.owner.name.as_deref())?;
        metadata.set(
            "process_path",
            flow.owner.path.as_ref().and_then(|path| path.to_str()),
        )?;
        self.budget.store(INSTRUCTION_BUDGET, Ordering::Relaxed);
        let decision = function.call::<Value>(metadata).map_err(|_| {
            if self.budget.load(Ordering::Relaxed) < u64::from(INSTRUCTION_STEP) {
                anyhow::anyhow!("Lua route instruction limit exceeded")
            } else {
                anyhow::anyhow!("Lua route execution failed")
            }
        })?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn sample_context() -> crate::Context {
        crate::Context {
            inbound: "in".into(),
            user: None,
            user_id: None,
            host: "example.org".into(),
            ip: None,
            port: 443,
            network: "tcp".into(),
            source: "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
            process: None,
            origin: Default::default(),
        }
    }

    #[test]
    fn rejects_path_traversal_outside_root() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let outside = dir.path().join("secret.lua");
        std::fs::write(&outside, "return function() return true end").unwrap();

        let mut scripts = Scripts::new().unwrap();
        let mut owner = OwnerLookup::default();
        let err = scripts
            .load(&data_dir, "../secret.lua,PROXY", &mut owner)
            .unwrap_err();
        assert!(format!("{err:#}").contains("escapes data-dir"), "{err:#}");
    }

    #[test]
    fn aborts_infinite_loop_via_instruction_budget() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("loop.lua");
        std::fs::write(&script, "return function() while true do end end").unwrap();

        let mut scripts = Scripts::new().unwrap();
        let mut owner = OwnerLookup::default();
        let (func, target) = scripts
            .load(dir.path(), "loop.lua,PROXY", &mut owner)
            .unwrap();
        let ctx = sample_context();
        let flow = Flow {
            ctx: &ctx,
            owner: &crate::Owner::default(),
            known: OwnerLookup::ALL,
            detected: calibox_sniffer::ProtocolSet::ALL,
            protocol: Default::default(),
            domain_pending: false,
            host: &ctx.host,
            load: &Default::default(),
            domain: Some("example.org"),
            labels: &crate::domain_set::Labels::new("example.org"),
            ip: None,
            resolved: false,
            asn: &std::cell::Cell::new(None),
        };
        let err = scripts.select(&func, &flow, &target).unwrap_err();
        assert!(
            format!("{err:#}").contains("instruction limit exceeded"),
            "{err:#}"
        );
    }
}
