//! Puts the web pages into the program. They come from `CALIBOX_PANEL_UI`, or from
//! `web/public` if it was built.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn main() {
    println!("cargo:rerun-if-env-changed=CALIBOX_PANEL_UI");
    let required = env::var_os("CALIBOX_PANEL_UI").map(PathBuf::from);
    let root = required.clone().unwrap_or_else(|| {
        Path::new(&env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("web/public")
    });
    println!("cargo:rerun-if-changed={}", root.display());
    let mut files = Vec::new();
    if root.is_dir() {
        collect(&root, &root, &mut files);
    }
    files.sort();
    assert!(
        required.is_none() || files.iter().any(|(name, _)| name == "index.html"),
        "CALIBOX_PANEL_UI has no index.html"
    );
    let mut code = String::from("pub static FILES: &[(&str, &[u8])] = &[\n");
    for (name, path) in files {
        code += &format!("    ({name:?}, include_bytes!({path:?})),\n");
    }
    code += "];\n";
    let out = Path::new(&env::var_os("OUT_DIR").unwrap()).join("ui.rs");
    fs::write(out, code).unwrap();
}

fn collect(root: &Path, dir: &Path, files: &mut Vec<(String, PathBuf)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(root, &path, files);
        } else {
            let name = path.strip_prefix(root).unwrap().to_str().unwrap();
            files.push((name.replace('\\', "/"), path.canonicalize().unwrap()));
        }
    }
}
