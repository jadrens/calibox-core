//! Embeds the kernel modules of the directory in `CALIBOX_KERNEL_MODULES`. Each is named after the
//! kernel it was built for, `<uname -r>.ko`. Without the variable nothing is embedded.

use std::path::{Path, PathBuf};

const DIRECTORY: &str = "CALIBOX_KERNEL_MODULES";

fn main() {
    println!("cargo::rerun-if-env-changed={DIRECTORY}");
    let mut list = String::from("&[\n");
    if let Some(dir) = std::env::var_os(DIRECTORY).filter(|dir| !dir.is_empty()) {
        let dir = PathBuf::from(dir);
        println!("cargo::rerun-if-changed={}", dir.display());
        let modules = modules(&dir);
        assert!(!modules.is_empty(), "no .ko file in {}", dir.display());
        for path in modules {
            println!("cargo::rerun-if-changed={}", path.display());
            let release = path.file_stem().unwrap().to_str().expect("a UTF-8 name");
            check(&path, release);
            list +=
                &format!("Module {{ release: {release:?}, data: include_bytes!({path:?}) }},\n");
        }
    }
    list += "]\n";
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("modules.rs");
    std::fs::write(out, list).unwrap();
}

fn modules(dir: &Path) -> Vec<PathBuf> {
    let mut modules: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("{DIRECTORY}={}: {error}", dir.display()))
        .map(|entry| entry.unwrap().path().canonicalize().unwrap())
        .filter(|path| path.extension().is_some_and(|extension| extension == "ko"))
        .collect();
    modules.sort();
    modules
}

/// The module only knows the commit of its kernel, not the whole release.
fn check(path: &Path, release: &str) {
    let data = std::fs::read(path).unwrap();
    let field = |key: &str| {
        data.split(|byte| *byte == 0)
            .find_map(|text| text.strip_prefix(key.as_bytes()))
            .map(|value| String::from_utf8_lossy(value).into_owned())
            .unwrap_or_else(|| panic!("{}: no {key} in the module", path.display()))
    };
    let name = field("name=");
    assert!(
        name == "tcp_cbcc",
        "{}: is {name}, not tcp_cbcc",
        path.display()
    );
    let commit = |text: &str| {
        text.split(['-', ' '])
            .find(|part| {
                part.len() >= 8
                    && part.starts_with('g')
                    && part[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            .map(str::to_owned)
    };
    let vermagic = field("vermagic=");
    assert!(
        commit(release).is_some() && commit(release) == commit(&vermagic),
        "{}: the name must be the `uname -r` of its kernel, the module is for {vermagic}",
        path.display()
    );
}
