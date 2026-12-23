//! Loads the congestion controls as calibox does at startup. Needs root.

fn main() {
    #[cfg(target_os = "linux")]
    {
        let start = std::time::Instant::now();
        match calibox_tcp_cc::ensure_loaded() {
            Ok(status) => println!("{status:?} in {} ms", start.elapsed().as_millis()),
            Err(error) => {
                eprintln!("{error:#}");
                std::process::exit(1);
            }
        }
    }
}
