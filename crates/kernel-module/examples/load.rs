//! Loads the embedded kernel module as calibox does at startup: `load DATA-DIR`. Needs root.

fn main() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let dir = std::env::args_os().nth(1).expect("the data directory");
        match calibox_kernel_module::ensure_loaded(dir.as_ref()) {
            Ok(status) => println!("{status:?}"),
            Err(error) => {
                println!("{error:#}");
                std::process::exit(1);
            }
        }
    }
}
