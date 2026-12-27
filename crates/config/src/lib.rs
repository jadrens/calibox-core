mod loader;
mod node;
mod paths;
mod perf;
mod privilege;
mod protocol;
mod types;
mod users;
mod validate;
pub mod version;

#[cfg(test)]
mod tests;

pub use node::Node;
pub use perf::{
    FindMode, LoadMode, PerfConfig, PerfProfile, ProfileOr, ResolvedDomainMatcher,
    ResolvedIpMatcher, ResolvedPerf, ResolvedSimd, RoutePerfConfig, SimdMode, cpu_supports_simd,
};
pub use privilege::{
    AdtpFtcpAction, AdtpFtcpPolicy, IcmpPrivilegePolicy, OnUnprivilegedConfig, PortConflictPolicy,
    PortFormula, PrivilegedPortPolicy, ResolvedOnUnprivileged, SocketBindPrivilegePolicy,
    TcpCcPrivilegePolicy, TproxyPrivilegePolicy, TunPrivilegePolicy, UnprivilegedDefault,
};
pub use protocol::{ADTP, AdtpTransport, Level, Network, PROTOCOLS, Protocol, Role};
pub use types::{
    ApiConfig, Artifact, BindAddresses, Binding, Config, CoreConfig, Inbound, LogLevel, Mode,
    ModeSwitchBehavior, PersistConfig, Proxy, ResolvedStatsConfig, StatsConfig, StatsRecord,
    StatsRetention, Tun, UpdateInterval, Updates,
};
pub use users::User;
pub use validate::{InboundPortConflict, PortTracker};
