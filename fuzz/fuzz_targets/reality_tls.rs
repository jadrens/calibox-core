#![no_main]

use std::io::Cursor;

use calibox_reality::{
    DEFAULT_CLIENT_VERSION, RealityClientConfig, RealityClientConnection, RealityServerConfig,
    RealityServerConnection,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    calibox_reality::fuzz::fuzz_wire(data);

    let srv_cfg = RealityServerConfig {
        private_key: [0x11; 32],
        short_ids: vec![[0x22; 8]],
        dest: "www.example.com:443".to_owned(),
        max_time_diff: None,
        min_client_version: None,
        max_client_version: None,
        cipher_suites: Vec::new(),
        mldsa65_seed: None,
    };
    if let Ok(mut srv) = RealityServerConnection::new(srv_cfg) {
        let mut cur = Cursor::new(data);
        let _ = srv.read_tls(&mut cur);
        let _ = srv.process_new_packets();
    }

    let cli_cfg = RealityClientConfig {
        public_key: [0x33; 32],
        short_id: [0x22; 8],
        server_name: "www.example.com".to_owned(),
        cipher_suites: Vec::new(),
        mldsa65_verify: None,
        client_version: DEFAULT_CLIENT_VERSION,
    };
    if let Ok(mut cli) = RealityClientConnection::new(cli_cfg) {
        let mut sink = Vec::new();
        while cli.wants_write() {
            if cli.write_tls(&mut sink).unwrap_or(0) == 0 {
                break;
            }
        }
        let mut cur = Cursor::new(data);
        let _ = cli.read_tls(&mut cur);
        let _ = cli.process_new_packets();
    }
});
