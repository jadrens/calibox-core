mod inbound;
mod limit;
mod outbound;
mod parsers;
mod tcp_cc;
#[cfg(test)]
mod tests;
mod transport;

pub use inbound::Inbound;
pub(crate) use inbound::InboundTransport;
pub(crate) use outbound::OutboundTransport;
pub use outbound::Proxy;
pub use parsers::{Id, user_id};
pub(crate) use {inbound::resolve_tfo, tcp_cc::tcp_congestion, transport::reality_only};

#[cfg(test)]
pub use inbound::Fallback;
#[cfg(test)]
pub use limit::LimitFallback;
#[cfg(test)]
pub use parsers::VerLimit;

#[cfg(test)]
pub(crate) use tests::{
    SampleOptions, sample, sample_with, sample_with_encryption, sample_with_fallback,
    sample_with_xudp, sample_with_xudp_encryption,
};
