//! Decides whether to load, and keeps the result in bpffs so that it outlives the process.

use crate::load::{self, Kernel, Registered};
use crate::{object, sys};
use anyhow::{Context, Result, bail};
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};

const BPFFS: &str = "/sys/fs/bpf";
/// Same directory as `tools/tcp-cc/load.sh`.
const PINS: &str = "calibox-tcp-cc";
const BPF_FS_MAGIC: i64 = 0xcafe_4a11;

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    /// Already there: loaded by an earlier run, or by `load.sh`.
    Present,
    Loaded {
        object: &'static str,
    },
    Replaced {
        object: &'static str,
    },
}

/// Makes `cb_bbr*` and `cb_brutal` available. They stay loaded when the process exits, so that a
/// restart keeps the learned bandwidth. Takes up to a second when it has to load.
pub fn ensure_loaded() -> Result<Status> {
    let pins = Path::new(BPFFS).join(PINS);
    let tag = pins.join(format!("version_{:016x}", object::version()));
    // Without root bpffs cannot be read, but others may have loaded the modules.
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        if registered() {
            return Ok(Status::Present);
        }
        bail!("loading needs root");
    }
    if tag.exists() && registered() {
        return Ok(Status::Present);
    }
    mount_bpffs()?;
    let _lock = lock()?;
    let replace = match installed(&pins)? {
        Installed::Current(current) if current == tag => return Ok(Status::Present),
        // Loaded by hand, so replacing it is up to the user.
        Installed::Manual => return Ok(Status::Present),
        Installed::Current(_) => {
            unload(&pins)?;
            true
        }
        Installed::Broken => {
            unload(&pins)?;
            false
        }
        Installed::Nothing => false,
    };
    let object = load_all(&pins, &tag).map_err(|error| {
        let denied = error
            .root_cause()
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        if denied {
            error.context("needs CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN")
        } else {
            error
        }
    })?;
    Ok(if replace {
        Status::Replaced { object }
    } else {
        Status::Loaded { object }
    })
}

fn registered() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .is_ok_and(|list| list.split_whitespace().any(|name| name == "cb_bbr"))
}

enum Installed {
    Nothing,
    /// Complete and loaded by calibox. Holds the path of its version tag.
    Current(PathBuf),
    Manual,
    /// Left by a load that did not finish.
    Broken,
}

fn installed(pins: &Path) -> Result<Installed> {
    if !pins.exists() {
        // After an unload the kernel keeps the names for a moment.
        for _ in 0..20 {
            if !registered() {
                return Ok(Installed::Nothing);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        // Loaded with another PIN directory.
        return Ok(Installed::Manual);
    }
    if !registered() || !pins.join("hook").exists() {
        return Ok(Installed::Broken);
    }
    for entry in std::fs::read_dir(pins)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with("version_") {
            return Ok(Installed::Current(entry.path()));
        }
    }
    // A load of ours that stopped before the tag still has these.
    Ok(if pins.join("loading").exists() {
        Installed::Broken
    } else {
        Installed::Manual
    })
}

fn mount_bpffs() -> Result<()> {
    // SAFETY: statfs is plain data, and the path is a valid C string.
    let is_bpffs = unsafe {
        let mut info: libc::statfs = std::mem::zeroed();
        libc::statfs(c"/sys/fs/bpf".as_ptr(), &mut info) == 0
            && info.f_type as i64 & 0xffff_ffff == BPF_FS_MAGIC
    };
    if is_bpffs {
        return Ok(());
    }
    // SAFETY: all arguments are valid C strings, and bpffs takes no data.
    let result = unsafe {
        libc::mount(
            c"bpf".as_ptr(),
            c"/sys/fs/bpf".as_ptr(),
            c"bpf".as_ptr(),
            0,
            std::ptr::null(),
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("mounting /sys/fs/bpf");
    }
    Ok(())
}

/// Two processes starting together must not load twice. Released when the file is closed.
fn lock() -> Result<File> {
    let dir = File::open(BPFFS).with_context(|| format!("opening {BPFFS}"))?;
    // SAFETY: the descriptor is open.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("locking /sys/fs/bpf");
    }
    Ok(dir)
}

/// The root of the cgroup v2 tree, also when v1 is mounted beside it.
fn cgroup_root() -> Result<File> {
    let mounts = std::fs::read_to_string("/proc/self/mounts")?;
    let path = mounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ').skip(1);
            Some((fields.next()?, fields.next()?))
        })
        .find_map(|(path, kind)| (kind == "cgroup2").then_some(path))
        .context("no cgroup v2 mount for the setsockopt hook")?;
    File::open(path).with_context(|| format!("opening {path}"))
}

fn load_all(pins: &Path, tag: &Path) -> Result<&'static str> {
    let kernel = Kernel::read()?;
    let cgroup = cgroup_root()?;
    let shared = Path::new(BPFFS);
    std::fs::create_dir(pins).with_context(|| format!("creating {}", pins.display()))?;
    let marker = pins.join("loading");
    let result = (|| {
        std::fs::create_dir(&marker)?;
        let mut failure = None;
        for object in kernel.candidates()? {
            match load::load_cc(*object, &kernel, shared) {
                Ok(loaded) => {
                    let result = install(&loaded, &kernel, &cgroup, pins, shared);
                    if result.is_err() {
                        loaded.ops.iter().for_each(Registered::unregister);
                    }
                    return result.map(|()| object.name);
                }
                Err(error) => {
                    tracing::debug!(object = object.name, "{error:#}");
                    failure = Some(error);
                }
            }
        }
        Err(failure.context("no object for this kernel")?)
    })();
    match result.and_then(|name| {
        std::fs::create_dir(tag)?;
        std::fs::remove_dir(&marker)?;
        Ok(name)
    }) {
        Ok(name) => Ok(name),
        Err(error) => {
            let _ = unload(pins);
            Err(error)
        }
    }
}

fn install(
    loaded: &load::Loaded,
    kernel: &Kernel,
    cgroup: &File,
    pins: &Path,
    shared: &Path,
) -> Result<()> {
    for ops in &loaded.ops {
        // The map is needed to unregister, the link keeps the registration.
        sys::pin(&ops.map, &pins.join(format!("map_{}", ops.name)))?;
        if let Some(link) = &ops.link {
            sys::pin(link, &pins.join(&ops.name))?;
        }
    }
    if let Some(profiles) = &loaded.profiles {
        sys::pin(profiles, &pins.join("profiles"))?;
    }
    let hook = load::load_hook(kernel, shared).context("loading the setsockopt hook")?;
    sys::pin(&hook, &pins.join("hook"))?;
    sys::attach_hook(cgroup, &hook).context("attaching the setsockopt hook")
}

/// Open connections keep the version they started with.
fn unload(pins: &Path) -> Result<()> {
    if let Ok(hook) = sys::open_pin(&pins.join("hook"))
        && let Ok(cgroup) = cgroup_root()
    {
        let _ = sys::detach_hook(&cgroup, &hook);
    }
    for entry in std::fs::read_dir(pins)? {
        let path = entry?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if let Some(ops) = name.strip_prefix("map_")
            && !pins.join(ops).exists()
            && let Ok(map) = sys::open_pin(&path)
        {
            let _ = sys::clear_map_value(&map);
        }
    }
    for entry in std::fs::read_dir(pins)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    std::fs::remove_dir(pins).context("removing the old pins")
}
