//! Alone in its process, because the level and the callsite cache of tracing are global.
use calibox_webapi::monitor::{allows_tracing_level, log_layer, set_log_level};
use tracing::Level;
use tracing_subscriber::{filter::filter_fn, prelude::*};

#[test]
fn a_new_log_level_reaches_known_callsites() {
    // Stands for the terminal output, which also shows other crates.
    let terminal = tracing_subscriber::fmt::layer()
        .with_filter(filter_fn(|meta| allows_tracing_level(meta.level())));
    tracing_subscriber::registry()
        .with(terminal)
        .with(log_layer())
        .init();
    let enabled = || {
        [
            tracing::enabled!(target: "quinn_proto", Level::DEBUG),
            tracing::enabled!(target: "quinn_proto", Level::INFO),
            tracing::enabled!(target: "quinn_proto", Level::ERROR),
        ]
    };
    assert_eq!(enabled(), [false, true, true]);
    set_log_level("debug");
    assert_eq!(enabled(), [true, true, true]);
    set_log_level("error");
    assert_eq!(enabled(), [false, false, true]);
    set_log_level("info");
    assert_eq!(enabled(), [false, true, true]);
}
