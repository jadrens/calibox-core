fn main() {
    println!("cargo:rerun-if-changed=src/sock_info.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/sock_info.c")
            .warnings(true)
            .compile("calibox_macos_sock");
    }
}
