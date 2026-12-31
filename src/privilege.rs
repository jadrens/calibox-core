//! Central resolver applying `config.on-unprivileged` against detected process capabilities.

use anyhow::{Result, bail};
use calibox_config::{
    AdtpFtcpAction, Config, IcmpPrivilegePolicy, Node, PortConflictPolicy, PortTracker,
    PrivilegedPortPolicy, SocketBindPrivilegePolicy, TcpCcPrivilegePolicy, TproxyPrivilegePolicy,
    TunPrivilegePolicy,
};
use calibox_transport::ftcp::FtcpMode;
use calibox_transport::privilege::{Capabilities, RuntimeWarning};
use calibox_tun::ForwardIcmp;
use std::collections::HashSet;

fn remap_privileged_port(orig: u16, policy: &PrivilegedPortPolicy) -> Result<Option<u16>> {
    match policy {
        PrivilegedPortPolicy::Error | PrivilegedPortPolicy::Skip => Ok(None),
        PrivilegedPortPolicy::Remap {
            overrides, formula, ..
        } => {
            if let Some(&mapped) = overrides.get(&orig) {
                return Ok(Some(mapped));
            }
            if let Some(f) = formula {
                return f
                    .eval_unprivileged(orig)
                    .map(Some)
                    .map_err(|e| anyhow::anyhow!("{e}"));
            }
            bail!(
                "privileged port {orig} has no matching override or formula in config.on-unprivileged.privileged-port"
            );
        }
    }
}

/// Why this process cannot use the Fake-TCP transport of a node.
struct NoFakeTcp {
    transport: &'static str,
    /// Enough for the mode that is tried first.
    needs: Vec<&'static str>,
    reason: String,
}

fn no_fake_tcp(node: &Node, inbound: bool, caps: &Capabilities) -> Result<Option<NoFakeTcp>> {
    let (Some(transport), Some(modes)) = (node.adtp_transport(), node.ftcp_modes()?) else {
        return Ok(None);
    };
    let transport = transport.name;
    if inbound && node.is_adtp_ftcp_tls() {
        if !caps.linux_ftcp_tun {
            return Ok(Some(NoFakeTcp {
                transport,
                needs: vec!["linux"],
                reason: "on inbound is only supported on Linux (ftcp-mode: raw)".to_owned(),
            }));
        }
        if FtcpMode::Raw.available(caps) {
            return Ok(None);
        }
        let raw_needs = FtcpMode::Raw.needs(caps);
        return Ok(Some(NoFakeTcp {
            transport,
            needs: raw_needs.to_vec(),
            reason: format!(
                "on inbound cannot run here (raw needs {})",
                raw_needs.join(" and ")
            ),
        }));
    }
    let modes = modes.candidates();
    if modes.iter().any(|mode| mode.available(caps)) {
        return Ok(None);
    }
    if !caps.linux_ftcp_tun && !caps.windows_ftcp {
        return Ok(Some(NoFakeTcp {
            transport,
            needs: vec!["linux"],
            reason: "is only supported on Linux and Windows".to_owned(),
        }));
    }
    let needs = |mode: &FtcpMode| format!("{mode} needs {}", mode.needs(caps).join(" and "));
    let reasons: Vec<String> = modes.iter().map(needs).collect();
    Ok(Some(NoFakeTcp {
        transport,
        needs: modes[0].needs(caps).to_vec(),
        reason: format!("cannot run here ({})", reasons.join("; ")),
    }))
}

fn syn_bait_fail_open(node: &Node) -> Option<bool> {
    if node.kind != "direct-lab" {
        return None;
    }
    match node.option("syn-bait") {
        Some(serde_json::Value::Bool(true)) => Some(false),
        Some(serde_json::Value::Object(map)) => {
            let enabled = map
                .get("enable")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let fail_open = map
                .get("fail-open")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            enabled.then_some(fail_open)
        }
        _ => None,
    }
}

#[cfg(any(all(windows, feature = "tsubasa"), all(test, feature = "tsubasa")))]
fn wants_tsubasa_windivert_probe(cfg: &Config) -> bool {
    cfg.outbounds
        .iter()
        .any(|node| matches!(node.tsubasa_transport(), Ok(Some("faketcp" | "auto"))))
}

/// Loads the drivers that the nodes need now, because only then it shows whether Windows lets them
/// run. If it does not, `config.on-unprivileged` applies.
#[cfg(windows)]
pub(crate) fn probe_windows_drivers(cfg: &Config, caps: &mut Capabilities) -> Result<()> {
    let mut wants_ftcp = false;
    for node in (cfg.inbounds.iter().map(|i| &i.node)).chain(&cfg.outbounds) {
        let modes = node.ftcp_modes()?;
        wants_ftcp |= modes.is_some_and(|modes| modes.contains(FtcpMode::Driver));
    }
    if wants_ftcp
        && caps.can_adtp_ftcp_driver()
        && let Err(error) = calibox_windows::probe_ftcp_driver()
    {
        tracing::warn!("no driver for adtp-ftcp: {error}");
        caps.windows_ftcp_driver = false;
    }

    let wants_syn_bait = cfg
        .outbounds
        .iter()
        .any(|node| syn_bait_fail_open(node).is_some());
    #[cfg(feature = "tsubasa")]
    let wants_tsubasa_windivert = wants_tsubasa_windivert_probe(cfg);
    #[cfg(not(feature = "tsubasa"))]
    let wants_tsubasa_windivert = false;
    if (wants_syn_bait || wants_tsubasa_windivert)
        && caps.can_syn_bait()
        && let Err(error) = calibox_windows::probe_windivert()
    {
        if wants_tsubasa_windivert {
            tracing::warn!("no WinDivert driver for tsubasa faketcp: {error}");
        } else {
            tracing::debug!("no driver for syn-bait: {error}");
        }
        caps.windows_windivert = false;
    }

    let asks = cfg
        .outbounds
        .iter()
        .any(|node| node.has_tcp_congestion() && !node.has_default_dirtls_tcp_congestion());
    // The default of DirTLS, which is no reason to complain.
    let likes = cfg.outbounds.iter().any(Node::uses_ebpf_congestion);
    if caps.windows_tcp_cc_driver && (asks || likes) {
        match calibox_windows::tcp_cc_driver::open() {
            Ok(driver) => {
                calibox_transport::net::set_congestion_driver(Some(driver.into_handle()));
                tracing::info!("tcp-cc-win.sys controls the congestion of outbound connections");
            }
            Err(error) => {
                if asks || error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!("no driver for tcp-congestion: {error}");
                }
                caps.windows_tcp_cc_driver = false;
            }
        }
    }
    Ok(())
}

fn has_host_managed_tun_routing(opts: &calibox_tun::Config) -> bool {
    opts.auto_route
        || opts.linux.auto_redirect
        || opts.strict_route
        || opts.auto_route_lan
        || !opts.route_exclude_address.is_empty()
        || !opts.linux.exclude_interface.is_empty()
        || !opts.linux.include_interface.is_empty()
        || !opts.linux.exclude_uid.is_empty()
        || !opts.linux.exclude_uid_range.is_empty()
}

fn clear_host_managed_tun_routing(opts: &mut calibox_tun::Config) {
    opts.auto_route = false;
    opts.linux.route_mode = calibox_tun::RouteMode::Black;
    opts.linux.auto_redirect = false;
    opts.strict_route = false;
    opts.auto_route_lan = false;
    opts.route_exclude_address.clear();
    opts.linux.exclude_interface.clear();
    opts.linux.include_interface.clear();
    opts.linux.exclude_uid.clear();
    opts.linux.exclude_uid_range.clear();
}

/// Evaluate and apply `cfg.config.on_unprivileged` according to `caps`.
/// Returns all structured degradation warnings produced.
pub(crate) fn apply_unprivileged_policy(
    cfg: &mut Config,
    caps: &Capabilities,
) -> Result<Vec<RuntimeWarning>> {
    let policy = cfg.config.on_unprivileged.resolve();
    let mut warnings = Vec::new();
    let mut mutated = false;

    // 1. TPROXY inbounds require Linux/Android kernel support and CAP_NET_ADMIN.
    if !caps.can_tproxy() {
        let mut kept = Vec::with_capacity(cfg.inbounds.len());
        for inbound in cfg.inbounds.drain(..) {
            if inbound.node.kind == "tproxy" {
                let (reason, req_cap) = if !caps.linux_tproxy {
                    (
                        "Linux/Android transparent socket support (IP_TRANSPARENT) is unavailable on this platform",
                        "linux_tproxy",
                    )
                } else {
                    ("CAP_NET_ADMIN is unavailable", "CAP_NET_ADMIN")
                };
                match policy.tproxy {
                    TproxyPrivilegePolicy::Error => {
                        bail!(
                            "inbound '{}' uses type 'tproxy' which cannot run here ({reason}); set config.on-unprivileged.tproxy: skip",
                            inbound.node.name
                        );
                    }
                    TproxyPrivilegePolicy::Skip => {
                        mutated = true;
                        let name = inbound.node.name.clone();
                        let listen = inbound.listen.to_string();
                        warnings.push(RuntimeWarning::privilege(
                            "priv.tproxy.skip",
                            "tproxy",
                            format!("inbound:{name}"),
                            [req_cap],
                            "skip",
                            Some(listen),
                            None,
                            format!("inbound '{name}' (tproxy) skipped because {reason}"),
                        ));
                        continue;
                    }
                }
            }
            kept.push(inbound);
        }
        cfg.inbounds = kept;
    }

    let on_conflict = match &policy.privileged_port {
        PrivilegedPortPolicy::Remap { on_conflict, .. } => *on_conflict,
        _ => PortConflictPolicy::Error,
    };

    // Pre-seed protocol-, interface-, and IP-aware occupied port tracker with listeners that
    // will not be relocated in Steps 2 or 3 (including HY2 `hop-ports` ranges).
    let mut occupied_ports = PortTracker::default();
    if cfg.api.enable && (caps.net_bind_service || cfg.api.listen.port() >= 1024) {
        let _ = occupied_ports.try_reserve(
            None,
            cfg.api.listen.ip(),
            true,
            false,
            cfg.api.listen.port(),
        );
    }
    if cfg.dns.enable && (caps.net_bind_service || cfg.dns.listen.port() >= 1024) {
        let _ = occupied_ports.try_reserve(
            None,
            cfg.dns.listen.ip(),
            true,
            true,
            cfg.dns.listen.port(),
        );
    }
    for ib in &cfg.inbounds {
        #[cfg(feature = "tsubasa")]
        let tsubasa_degrading = ib
            .node
            .tsubasa_transport()?
            .is_some_and(|t| t != "udp" && !caps.can_tsubasa_faketcp_server());
        #[cfg(not(feature = "tsubasa"))]
        let tsubasa_degrading = false;
        if no_fake_tcp(&ib.node, true, caps)?.is_none()
            && !tsubasa_degrading
            && (caps.net_bind_service || ib.listen.port() >= 1024)
        {
            let _ = occupied_ports.try_reserve_inbound(ib)?;
        }
    }

    // 2. Fake-TCP (`adtp-ftcp`) on outbounds and inbounds.
    for node in &mut cfg.outbounds {
        let Some(missing) = no_fake_tcp(node, false, caps)? else {
            continue;
        };
        let (transport, req_caps) = (missing.transport, &missing.needs);
        let (reason, adtp_policy) = (&missing.reason, &policy.adtp_ftcp);
        match adtp_policy.action {
            AdtpFtcpAction::Error => {
                bail!(
                    "outbound '{}' uses '{transport}', which {reason}; set config.on-unprivileged.adtp-ftcp to fallback-udp, fallback-tcp or disable",
                    node.name
                );
            }
            AdtpFtcpAction::FallbackUdp => {
                mutated = true;
                let mut port_note = String::new();
                let mut from_desc = transport.to_owned();
                let mut to_desc = "adtp-udp".to_owned();
                if let Some(formula) = &adtp_policy.port {
                    if let Some((old_addr, new_addr)) = node
                        .adtp_server_addr()
                        .map(|a| a.port())
                        .map(|p| formula.eval_port(p))
                        .transpose()
                        .map_err(|e| anyhow::anyhow!("outbound '{}' {e}", node.name))?
                        .and_then(|np| node.set_adtp_server_addr_port(np))
                    {
                        from_desc = format!("{transport} ({old_addr})");
                        to_desc = format!("adtp-udp ({new_addr})");
                        port_note = format!(" and remapped server-addr {old_addr} -> {new_addr}");
                    } else if let Some(old_port) = node.server_port() {
                        let new_port = formula
                            .eval_port(old_port)
                            .map_err(|e| anyhow::anyhow!("outbound '{}' {e}", node.name))?;
                        if node.set_server_port(new_port) {
                            from_desc = format!("{transport} (port {old_port})");
                            to_desc = format!("adtp-udp (port {new_port})");
                            port_note = format!(" and remapped port {old_port} -> {new_port}");
                        }
                    }
                }
                let lost_tls_disguise = node.is_adtp_ftcp_tls();
                node.set_transport_adtp_udp();
                let look_note = if lost_tls_disguise {
                    tracing::warn!(
                        outbound = %node.name,
                        "adtp-ftcp-tls fallback-udp stripped 'sni': TLS 1.3 wire disguise is lost on plain adtp-udp"
                    );
                    "; TLS 1.3 wire disguise stripped — traffic no longer looks like TLS 1.3"
                } else {
                    ""
                };
                warnings.push(RuntimeWarning::privilege(
                    "priv.adtp_ftcp.fallback_udp",
                    "adtp-ftcp",
                    format!("outbound:{}", node.name),
                    req_caps.iter().copied(),
                    "fallback-udp",
                    Some(from_desc),
                    Some(to_desc),
                    format!(
                        "outbound '{}' degraded from '{transport}' to 'adtp-udp'{port_note} (wire fingerprint changed; server must accept adtp-udp{look_note})",
                        node.name
                    ),
                ));
            }
            AdtpFtcpAction::FallbackTcp => {
                mutated = true;
                if !node.has_transport_or_protocol_encryption() {
                    let reason = format!(
                        "'{transport}' fallback-tcp blocked to prevent plaintext downgrade (no outer TLS/Reality or protocol encryption)"
                    );
                    node.mark_disabled(reason.clone());
                    warnings.push(RuntimeWarning::privilege(
                        "priv.adtp_ftcp.fallback_tcp_blocked",
                        "adtp-ftcp",
                        format!("outbound:{}", node.name),
                        req_caps.iter().copied(),
                        "disable",
                        Some(transport.to_owned()),
                        Some("disabled".to_owned()),
                        format!("outbound '{}' disabled: {reason}", node.name),
                    ));
                    continue;
                }
                let mut port_note = String::new();
                let mut from_desc = transport.to_owned();
                let mut to_desc = "tcp".to_owned();
                let adtp_addr = node.adtp_server_addr();
                let base_port = adtp_addr.map(|a| a.port()).or_else(|| node.server_port());
                if let Some(addr) = adtp_addr {
                    node.set_server_host_if_missing(&addr.ip().to_string());
                }
                if let Some(formula) = &adtp_policy.port {
                    if let Some(old_port) = base_port {
                        let new_port = formula
                            .eval_port(old_port)
                            .map_err(|e| anyhow::anyhow!("outbound '{}' {e}", node.name))?;
                        if node.set_server_port(new_port) {
                            from_desc = format!("{transport} (port {old_port})");
                            to_desc = format!("tcp (port {new_port})");
                            port_note = format!(" and remapped port {old_port} -> {new_port}");
                        }
                    }
                } else if let Some(addr) = adtp_addr
                    && node.set_server_port(addr.port())
                {
                    from_desc = format!("{transport} ({addr})");
                    to_desc = format!("tcp (port {})", addr.port());
                }
                let lost_tls_disguise = node.is_adtp_ftcp_tls();
                node.set_transport_tcp();
                let look_note = if lost_tls_disguise {
                    tracing::warn!(
                        outbound = %node.name,
                        "adtp-ftcp-tls fallback-tcp stripped 'sni': ADTP TLS 1.3 wire disguise is lost on plain tcp"
                    );
                    "; TLS 1.3 wire disguise stripped"
                } else {
                    ""
                };
                warnings.push(RuntimeWarning::privilege(
                    "priv.adtp_ftcp.fallback_tcp",
                    "adtp-ftcp",
                    format!("outbound:{}", node.name),
                    req_caps.iter().copied(),
                    "fallback-tcp",
                    Some(from_desc),
                    Some(to_desc),
                    format!(
                        "outbound '{}' degraded from '{transport}' to plain 'tcp'{port_note} (ADTP disabled; server must accept TCP{look_note})",
                        node.name
                    ),
                ));
            }
            AdtpFtcpAction::Disable => {
                mutated = true;
                let reason = format!("'{transport}' {reason}");
                node.mark_disabled(reason.clone());
                warnings.push(RuntimeWarning::privilege(
                    "priv.adtp_ftcp.disable",
                    "adtp-ftcp",
                    format!("outbound:{}", node.name),
                    req_caps.iter().copied(),
                    "disable",
                    Some(transport.to_owned()),
                    Some("disabled".to_owned()),
                    format!("outbound '{}' disabled: {reason}", node.name),
                ));
            }
        }
    }

    let mut kept_inbounds = Vec::with_capacity(cfg.inbounds.len());
    for mut inbound in cfg.inbounds.drain(..) {
        let Some(missing) = no_fake_tcp(&inbound.node, true, caps)? else {
            kept_inbounds.push(inbound);
            continue;
        };
        let (transport, req_caps) = (missing.transport, &missing.needs);
        let (reason, adtp_policy) = (&missing.reason, &policy.adtp_ftcp);
        match adtp_policy.action {
            AdtpFtcpAction::Error => {
                bail!(
                    "inbound '{}' uses '{transport}', which {reason}; set config.on-unprivileged.adtp-ftcp to fallback-udp, fallback-tcp or disable",
                    inbound.node.name
                );
            }
            AdtpFtcpAction::FallbackUdp | AdtpFtcpAction::FallbackTcp => {
                mutated = true;
                let is_tcp = matches!(adtp_policy.action, AdtpFtcpAction::FallbackTcp);
                if is_tcp && !inbound.node.has_transport_or_protocol_encryption() {
                    let name = inbound.node.name.clone();
                    warnings.push(RuntimeWarning::privilege(
                        "priv.adtp_ftcp.fallback_tcp_blocked",
                        "adtp-ftcp",
                        format!("inbound:{name}"),
                        req_caps.iter().copied(),
                        "skip",
                        Some(format!("{transport} ({})", inbound.listen)),
                        Some("skipped".to_owned()),
                        format!(
                            "inbound '{name}' ({transport}) skipped: fallback-tcp blocked to prevent plaintext downgrade (no outer TLS/Reality or protocol encryption)"
                        ),
                    ));
                    continue;
                }
                let old_addr = inbound.listen;
                let mut target_port = old_addr.port();
                if let Some(formula) = &adtp_policy.port {
                    target_port = formula
                        .eval_port(old_addr.port())
                        .map_err(|e| anyhow::anyhow!("inbound '{}' {e}", inbound.node.name))?;
                }
                if !caps.net_bind_service && target_port < 1024 {
                    let name = inbound.node.name.clone();
                    match &policy.privileged_port {
                        PrivilegedPortPolicy::Error => {
                            bail!(
                                "inbound '{name}' ({old_addr} -> port {target_port}) uses a privileged port (< 1024) which requires CAP_NET_BIND_SERVICE; set config.on-unprivileged.privileged-port (e.g. 'x + 10000' or 'skip')"
                            );
                        }
                        PrivilegedPortPolicy::Skip => {
                            warnings.push(RuntimeWarning::privilege(
                                "priv.port.skip",
                                "privileged-port",
                                format!("inbound:{name}"),
                                ["CAP_NET_BIND_SERVICE"],
                                "skip",
                                Some(old_addr.to_string()),
                                None,
                                format!(
                                    "inbound '{name}' on privileged port {old_addr} skipped after {transport} fallback"
                                ),
                            ));
                            continue;
                        }
                        PrivilegedPortPolicy::Remap { .. } => {
                            target_port =
                                remap_privileged_port(target_port, &policy.privileged_port)?
                                    .expect("remap returns Some");
                        }
                    }
                }
                inbound.listen.set_port(target_port);
                let lost_tls_disguise = inbound.node.is_adtp_ftcp_tls();
                let had_http_target = inbound
                    .node
                    .option("transport")
                    .and_then(|t| t.get("config"))
                    .and_then(|c| c.get("http-target"))
                    .is_some_and(|v| !v.is_null());
                if is_tcp {
                    inbound.node.set_transport_tcp();
                } else {
                    inbound.node.set_transport_adtp_udp();
                }
                if occupied_ports.try_reserve_inbound(&inbound)?.is_err() {
                    let name = inbound.node.name.clone();
                    match on_conflict {
                        PortConflictPolicy::Error => {
                            bail!(
                                "degraded inbound '{name}' listen {} (from {old_addr}) conflicts with another listener",
                                inbound.listen
                            );
                        }
                        PortConflictPolicy::Skip => {
                            warnings.push(RuntimeWarning::privilege(
                                "priv.port.conflict_skip",
                                "privileged-port",
                                format!("inbound:{name}"),
                                req_caps.iter().copied(),
                                "skip",
                                Some(old_addr.to_string()),
                                None,
                                format!(
                                    "inbound '{name}' on {old_addr} skipped because fallback listen {} conflicts with another listener",
                                    inbound.listen
                                ),
                            ));
                            continue;
                        }
                    }
                }
                let (code, action, proto_label) = if is_tcp {
                    ("priv.adtp_ftcp.fallback_tcp", "fallback-tcp", "tcp")
                } else {
                    ("priv.adtp_ftcp.fallback_udp", "fallback-udp", "adtp-udp")
                };
                let look_note = if lost_tls_disguise {
                    if had_http_target {
                        tracing::warn!(
                            inbound = %inbound.node.name,
                            action,
                            "adtp-ftcp-tls fallback stripped 'http-target': TLS 1.3 wire disguise and cover fallback are lost"
                        );
                        " (TLS 1.3 wire disguise and 'http-target' fallback stripped)"
                    } else {
                        tracing::warn!(
                            inbound = %inbound.node.name,
                            action,
                            "adtp-ftcp-tls fallback stripped 'target': TLS 1.3 wire disguise and target fallback are lost"
                        );
                        " (TLS 1.3 wire disguise and 'target' fallback stripped)"
                    }
                } else {
                    ""
                };
                warnings.push(RuntimeWarning::privilege(
                    code,
                    "adtp-ftcp",
                    format!("inbound:{}", inbound.node.name),
                    req_caps.iter().copied(),
                    action,
                    Some(format!("{transport} ({old_addr})")),
                    Some(format!("{proto_label} ({})", inbound.listen)),
                    format!(
                        "inbound '{}' degraded from '{transport}' on {old_addr} to '{proto_label}' on {}{look_note}",
                        inbound.node.name, inbound.listen
                    ),
                ));
                kept_inbounds.push(inbound);
            }
            AdtpFtcpAction::Disable => {
                mutated = true;
                let name = inbound.node.name.clone();
                warnings.push(RuntimeWarning::privilege(
                    "priv.adtp_ftcp.disable",
                    "adtp-ftcp",
                    format!("inbound:{name}"),
                    req_caps.iter().copied(),
                    "disable",
                    Some(format!("{transport} ({})", inbound.listen)),
                    Some("disabled".to_owned()),
                    format!("inbound '{name}' skipped: '{transport}' {reason}"),
                ));
            }
        }
    }
    cfg.inbounds = kept_inbounds;

    // 2.5. Tsubasa FakeTCP (`transport: faketcp | auto`) on outbounds and inbounds.
    #[cfg(feature = "tsubasa")]
    {
        let client_needs: &[&str] = if caps.windows_ftcp {
            if !caps.net_admin {
                &["Administrator"]
            } else {
                &["WinDivert"]
            }
        } else if caps.linux_ftcp_tun {
            &["CAP_NET_RAW"]
        } else {
            &["linux_or_windows_x86_64"]
        };
        let client_reason = if caps.windows_ftcp {
            if !caps.net_admin {
                "needs an elevated Administrator token for WinDivert"
            } else {
                "cannot load verified WinDivert.dll / WinDivert64.sys"
            }
        } else if caps.linux_ftcp_tun {
            "needs CAP_NET_RAW"
        } else {
            "is only supported on Linux and Windows x86_64"
        };

        for node in &mut cfg.outbounds {
            let Some(transport) = node.tsubasa_transport()? else {
                continue;
            };
            if transport == "udp" || caps.can_tsubasa_faketcp_client() {
                continue;
            }
            if transport == "auto" {
                mutated = true;
                let rewrote_look = node.tsubasa_look() == Some("tls");
                node.set_tsubasa_transport_udp();
                let look_note = if rewrote_look {
                    tracing::warn!(
                        outbound = %node.name,
                        "tsubasa: changed look from 'tls' to 'quic' when pinning transport=auto to udp"
                    );
                    "; changed look from 'tls' to 'quic'"
                } else {
                    ""
                };
                warnings.push(RuntimeWarning::privilege(
                    "priv.tsubasa_faketcp.auto_udp",
                    "tsubasa-faketcp",
                    format!("outbound:{}", node.name),
                    client_needs.iter().copied(),
                    "fallback-udp",
                    Some("auto".to_owned()),
                    Some("udp".to_owned()),
                    format!(
                        "outbound '{}' (tsubasa transport: auto) pinned to 'udp' because FakeTCP {client_reason}{look_note}",
                        node.name
                    ),
                ));
                continue;
            }
            let adtp_policy = &policy.adtp_ftcp;
            match adtp_policy.action {
                AdtpFtcpAction::Error => {
                    bail!(
                        "outbound '{}' uses tsubasa 'transport: faketcp', which {client_reason}; set config.on-unprivileged.adtp-ftcp to fallback-udp or disable",
                        node.name
                    );
                }
                AdtpFtcpAction::FallbackUdp => {
                    mutated = true;
                    let mut port_note = String::new();
                    let mut from_desc = "faketcp".to_owned();
                    let mut to_desc = "udp".to_owned();
                    if let Some(formula) = &adtp_policy.port
                        && let Some(old_port) = node.server_port()
                    {
                        let new_port = formula
                            .eval_port(old_port)
                            .map_err(|e| anyhow::anyhow!("outbound '{}' {e}", node.name))?;
                        if node.set_server_port(new_port) {
                            from_desc = format!("faketcp (port {old_port})");
                            to_desc = format!("udp (port {new_port})");
                            port_note = format!(" and remapped port {old_port} -> {new_port}");
                        }
                    }
                    let rewrote_look = node.tsubasa_look() == Some("tls");
                    node.set_tsubasa_transport_udp();
                    let look_note = if rewrote_look {
                        tracing::warn!(
                            outbound = %node.name,
                            "tsubasa: changed look from 'tls' to 'quic' on fallback-udp"
                        );
                        "; changed look from 'tls' to 'quic'"
                    } else {
                        ""
                    };
                    warnings.push(RuntimeWarning::privilege(
                        "priv.tsubasa_faketcp.fallback_udp",
                        "tsubasa-faketcp",
                        format!("outbound:{}", node.name),
                        client_needs.iter().copied(),
                        "fallback-udp",
                        Some(from_desc),
                        Some(to_desc),
                        format!(
                            "outbound '{}' degraded from tsubasa 'faketcp' to 'udp'{port_note}{look_note}",
                            node.name
                        ),
                    ));
                }
                AdtpFtcpAction::FallbackTcp | AdtpFtcpAction::Disable => {
                    mutated = true;
                    let reason = format!("tsubasa 'transport: faketcp' {client_reason}");
                    node.mark_disabled(reason.clone());
                    warnings.push(RuntimeWarning::privilege(
                        "priv.tsubasa_faketcp.disable",
                        "tsubasa-faketcp",
                        format!("outbound:{}", node.name),
                        client_needs.iter().copied(),
                        "disable",
                        Some("faketcp".to_owned()),
                        Some("disabled".to_owned()),
                        format!("outbound '{}' disabled: {reason}", node.name),
                    ));
                }
            }
        }

        let mut kept_tsubasa_inbounds = Vec::with_capacity(cfg.inbounds.len());
        for mut inbound in cfg.inbounds.drain(..) {
            let Some(transport) = inbound.node.tsubasa_transport()? else {
                kept_tsubasa_inbounds.push(inbound);
                continue;
            };
            if transport == "udp" || caps.can_tsubasa_faketcp_server() {
                kept_tsubasa_inbounds.push(inbound);
                continue;
            }
            if !caps.linux_ftcp_tun {
                bail!(
                    "tsubasa inbound '{}' transport '{transport}' is only supported on Linux",
                    inbound.node.name
                );
            }
            let mut srv_needs = Vec::new();
            if !caps.net_raw {
                srv_needs.push("CAP_NET_RAW");
            }
            if !caps.net_admin {
                srv_needs.push("CAP_NET_ADMIN");
            }
            let srv_reason = format!("needs {}", srv_needs.join(" and "));
            let transport_owned = transport.to_owned();

            if transport_owned == "auto" {
                mutated = true;
                let rewrote_look = inbound.node.tsubasa_look() == Some("tls");
                inbound.node.set_tsubasa_transport_udp();
                if (caps.net_bind_service || inbound.listen.port() >= 1024)
                    && occupied_ports.try_reserve_inbound(&inbound)?.is_err()
                {
                    match on_conflict {
                        PortConflictPolicy::Error => {
                            bail!(
                                "degraded inbound '{}' listen {} conflicts with another listener",
                                inbound.node.name,
                                inbound.listen
                            );
                        }
                        PortConflictPolicy::Skip => continue,
                    }
                }
                let look_note = if rewrote_look {
                    tracing::warn!(
                        inbound = %inbound.node.name,
                        "tsubasa: changed look from 'tls' to 'quic' when degrading transport=auto to udp"
                    );
                    "; changed look from 'tls' to 'quic'"
                } else {
                    ""
                };
                warnings.push(RuntimeWarning::privilege(
                    "priv.tsubasa_faketcp.auto_udp",
                    "tsubasa-faketcp",
                    format!("inbound:{}", inbound.node.name),
                    srv_needs,
                    "fallback-udp",
                    Some(format!("auto ({})", inbound.listen)),
                    Some(format!("udp ({})", inbound.listen)),
                    format!(
                        "inbound '{}' (tsubasa transport: auto) serving over UDP only because FakeTCP {srv_reason}{look_note}",
                        inbound.node.name
                    ),
                ));
                kept_tsubasa_inbounds.push(inbound);
                continue;
            }

            let adtp_policy = &policy.adtp_ftcp;
            match adtp_policy.action {
                AdtpFtcpAction::Error => {
                    bail!(
                        "inbound '{}' uses tsubasa 'transport: faketcp', which {srv_reason}; set config.on-unprivileged.adtp-ftcp to fallback-udp or disable",
                        inbound.node.name
                    );
                }
                AdtpFtcpAction::FallbackUdp => {
                    mutated = true;
                    let old_addr = inbound.listen;
                    let mut target_port = old_addr.port();
                    if let Some(formula) = &adtp_policy.port {
                        target_port = formula
                            .eval_port(old_addr.port())
                            .map_err(|e| anyhow::anyhow!("inbound '{}' {e}", inbound.node.name))?;
                    }
                    if !caps.net_bind_service && target_port < 1024 {
                        let name = inbound.node.name.clone();
                        match &policy.privileged_port {
                            PrivilegedPortPolicy::Error => {
                                bail!(
                                    "inbound '{name}' ({old_addr} -> port {target_port}) uses a privileged port (< 1024) which requires CAP_NET_BIND_SERVICE; set config.on-unprivileged.privileged-port"
                                );
                            }
                            PrivilegedPortPolicy::Skip => {
                                warnings.push(RuntimeWarning::privilege(
                                    "priv.port.skip",
                                    "privileged-port",
                                    format!("inbound:{name}"),
                                    ["CAP_NET_BIND_SERVICE"],
                                    "skip",
                                    Some(old_addr.to_string()),
                                    None,
                                    format!("inbound '{name}' on privileged port {old_addr} skipped after tsubasa faketcp fallback"),
                                ));
                                continue;
                            }
                            PrivilegedPortPolicy::Remap { .. } => {
                                target_port =
                                    remap_privileged_port(target_port, &policy.privileged_port)?
                                        .expect("remap returns Some");
                            }
                        }
                    }
                    inbound.listen.set_port(target_port);
                    let rewrote_look = inbound.node.tsubasa_look() == Some("tls");
                    inbound.node.set_tsubasa_transport_udp();
                    if occupied_ports.try_reserve_inbound(&inbound)?.is_err() {
                        match on_conflict {
                            PortConflictPolicy::Error => {
                                bail!(
                                    "degraded inbound '{}' listen {} (from {old_addr}) conflicts with another listener",
                                    inbound.node.name,
                                    inbound.listen
                                );
                            }
                            PortConflictPolicy::Skip => continue,
                        }
                    }
                    let look_note = if rewrote_look {
                        tracing::warn!(
                            inbound = %inbound.node.name,
                            "tsubasa: changed look from 'tls' to 'quic' on fallback-udp"
                        );
                        "; changed look from 'tls' to 'quic'"
                    } else {
                        ""
                    };
                    warnings.push(RuntimeWarning::privilege(
                        "priv.tsubasa_faketcp.fallback_udp",
                        "tsubasa-faketcp",
                        format!("inbound:{}", inbound.node.name),
                        srv_needs,
                        "fallback-udp",
                        Some(format!("faketcp ({old_addr})")),
                        Some(format!("udp ({})", inbound.listen)),
                        format!(
                            "inbound '{}' degraded from tsubasa 'faketcp' on {old_addr} to 'udp' on {}{look_note}",
                            inbound.node.name, inbound.listen
                        ),
                    ));
                    kept_tsubasa_inbounds.push(inbound);
                }
                AdtpFtcpAction::FallbackTcp | AdtpFtcpAction::Disable => {
                    mutated = true;
                    let name = inbound.node.name.clone();
                    warnings.push(RuntimeWarning::privilege(
                        "priv.tsubasa_faketcp.disable",
                        "tsubasa-faketcp",
                        format!("inbound:{name}"),
                        srv_needs,
                        "disable",
                        Some(format!("faketcp ({})", inbound.listen)),
                        Some("disabled".to_owned()),
                        format!(
                            "inbound '{name}' skipped: tsubasa 'transport: faketcp' {srv_reason}"
                        ),
                    ));
                }
            }
        }
        cfg.inbounds = kept_tsubasa_inbounds;
    }

    // 3. Privileged listen ports (< 1024) require CAP_NET_BIND_SERVICE.
    if !caps.net_bind_service {
        if cfg.api.enable && cfg.api.listen.port() < 1024 {
            let old = cfg.api.listen;
            match &policy.privileged_port {
                PrivilegedPortPolicy::Error => {
                    bail!(
                        "api.listen ({old}) uses a privileged port (< 1024) which requires CAP_NET_BIND_SERVICE; set config.on-unprivileged.privileged-port (e.g. 'x + 10000' or 'skip')"
                    );
                }
                PrivilegedPortPolicy::Skip => {
                    mutated = true;
                    cfg.api.enable = false;
                    warnings.push(RuntimeWarning::privilege(
                        "priv.port.skip",
                        "privileged-port",
                        "api",
                        ["CAP_NET_BIND_SERVICE"],
                        "skip",
                        Some(old.to_string()),
                        None,
                        format!("API listener on privileged port {old} disabled"),
                    ));
                }
                PrivilegedPortPolicy::Remap { .. } => {
                    let mapped = remap_privileged_port(old.port(), &policy.privileged_port)?
                        .expect("remap returns Some");
                    if !occupied_ports.try_reserve(None, old.ip(), true, false, mapped) {
                        match on_conflict {
                            PortConflictPolicy::Error => {
                                bail!(
                                    "remapped privileged api port {old} -> {mapped} conflicts with another listener"
                                );
                            }
                            PortConflictPolicy::Skip => {
                                mutated = true;
                                cfg.api.enable = false;
                                warnings.push(RuntimeWarning::privilege(
                                    "priv.port.conflict_skip",
                                    "privileged-port",
                                    "api",
                                    ["CAP_NET_BIND_SERVICE"],
                                    "skip",
                                    Some(old.to_string()),
                                    None,
                                    format!(
                                        "API listener on {old} disabled because remapped port {mapped} conflicts with another listener"
                                    ),
                                ));
                            }
                        }
                    } else {
                        mutated = true;
                        cfg.api.listen.set_port(mapped);
                        warnings.push(RuntimeWarning::privilege(
                            "priv.port.remap",
                            "privileged-port",
                            "api",
                            ["CAP_NET_BIND_SERVICE"],
                            "remap",
                            Some(old.to_string()),
                            Some(cfg.api.listen.to_string()),
                            format!(
                                "API listener remapped from privileged port {old} to {}",
                                cfg.api.listen
                            ),
                        ));
                    }
                }
            }
        }

        if cfg.dns.enable && cfg.dns.listen.port() < 1024 {
            let old = cfg.dns.listen;
            match &policy.privileged_port {
                PrivilegedPortPolicy::Error => {
                    bail!(
                        "dns.listen ({old}) uses a privileged port (< 1024) which requires CAP_NET_BIND_SERVICE; set config.on-unprivileged.privileged-port (e.g. 'x + 10000' or 'skip')"
                    );
                }
                PrivilegedPortPolicy::Skip => {
                    mutated = true;
                    cfg.dns.enable = false;
                    warnings.push(RuntimeWarning::privilege(
                        "priv.port.skip",
                        "privileged-port",
                        "dns",
                        ["CAP_NET_BIND_SERVICE"],
                        "skip",
                        Some(old.to_string()),
                        None,
                        format!("DNS listener on privileged port {old} disabled"),
                    ));
                }
                PrivilegedPortPolicy::Remap { .. } => {
                    let mapped = remap_privileged_port(old.port(), &policy.privileged_port)?
                        .expect("remap returns Some");
                    if !occupied_ports.try_reserve(None, old.ip(), true, true, mapped) {
                        match on_conflict {
                            PortConflictPolicy::Error => {
                                bail!(
                                    "remapped privileged dns port {old} -> {mapped} conflicts with another listener"
                                );
                            }
                            PortConflictPolicy::Skip => {
                                mutated = true;
                                cfg.dns.enable = false;
                                warnings.push(RuntimeWarning::privilege(
                                    "priv.port.conflict_skip",
                                    "privileged-port",
                                    "dns",
                                    ["CAP_NET_BIND_SERVICE"],
                                    "skip",
                                    Some(old.to_string()),
                                    None,
                                    format!(
                                        "DNS listener on {old} disabled because remapped port {mapped} conflicts with another listener"
                                    ),
                                ));
                            }
                        }
                    } else {
                        mutated = true;
                        cfg.dns.listen.set_port(mapped);
                        warnings.push(RuntimeWarning::privilege(
                            "priv.port.remap",
                            "privileged-port",
                            "dns",
                            ["CAP_NET_BIND_SERVICE"],
                            "remap",
                            Some(old.to_string()),
                            Some(cfg.dns.listen.to_string()),
                            format!(
                                "DNS listener remapped from privileged port {old} to {}",
                                cfg.dns.listen
                            ),
                        ));
                    }
                }
            }
        }

        let mut kept = Vec::with_capacity(cfg.inbounds.len());
        for mut ib in cfg.inbounds.drain(..) {
            if ib.listen.port() >= 1024 {
                kept.push(ib);
                continue;
            }
            let old = ib.listen;
            let name = ib.node.name.clone();
            match &policy.privileged_port {
                PrivilegedPortPolicy::Error => {
                    bail!(
                        "inbound '{name}' ({old}) uses a privileged port (< 1024) which requires CAP_NET_BIND_SERVICE; set config.on-unprivileged.privileged-port (e.g. 'x + 10000' or 'skip')"
                    );
                }
                PrivilegedPortPolicy::Skip => {
                    mutated = true;
                    warnings.push(RuntimeWarning::privilege(
                        "priv.port.skip",
                        "privileged-port",
                        format!("inbound:{name}"),
                        ["CAP_NET_BIND_SERVICE"],
                        "skip",
                        Some(old.to_string()),
                        None,
                        format!("inbound '{name}' on privileged port {old} skipped"),
                    ));
                }
                PrivilegedPortPolicy::Remap { .. } => {
                    let mapped = remap_privileged_port(old.port(), &policy.privileged_port)?
                        .expect("remap returns Some");
                    ib.listen.set_port(mapped);
                    if occupied_ports.try_reserve_inbound(&ib)?.is_err() {
                        match on_conflict {
                            PortConflictPolicy::Error => {
                                bail!(
                                    "remapped privileged inbound '{name}' port {old} -> {mapped} conflicts with another listener"
                                );
                            }
                            PortConflictPolicy::Skip => {
                                mutated = true;
                                warnings.push(RuntimeWarning::privilege(
                                    "priv.port.conflict_skip",
                                    "privileged-port",
                                    format!("inbound:{name}"),
                                    ["CAP_NET_BIND_SERVICE"],
                                    "skip",
                                    Some(old.to_string()),
                                    None,
                                    format!(
                                        "inbound '{name}' on {old} skipped because remapped port {mapped} conflicts with another listener"
                                    ),
                                ));
                            }
                        }
                    } else {
                        mutated = true;
                        warnings.push(RuntimeWarning::privilege(
                            "priv.port.remap",
                            "privileged-port",
                            format!("inbound:{name}"),
                            ["CAP_NET_BIND_SERVICE"],
                            "remap",
                            Some(old.to_string()),
                            Some(ib.listen.to_string()),
                            format!(
                                "inbound '{name}' remapped from privileged port {old} to {}",
                                ib.listen
                            ),
                        ));
                        kept.push(ib);
                    }
                }
            }
        }
        cfg.inbounds = kept;
    }

    // Reconcile proxy.tun / proxy.system-proxy references to any inbound removed in Steps 1–3
    // so `cfg.validate()` does not fail with `"unknown inbound"`.
    {
        let remaining_inbounds: HashSet<&str> =
            cfg.inbounds.iter().map(|i| i.node.name.as_str()).collect();
        if let Some(tun) = &cfg.proxy.tun
            && !remaining_inbounds.contains(tun.inbound.as_str())
        {
            let missing = tun.inbound.clone();
            cfg.proxy.tun = None;
            mutated = true;
            warnings.push(RuntimeWarning::privilege(
                "priv.tun.inbound_removed",
                "tun",
                "proxy.tun",
                ["CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE"],
                "disable",
                Some(format!("inbound:{missing}")),
                Some("disabled".to_owned()),
                format!(
                    "proxy.tun disabled because its referenced inbound '{missing}' was skipped by privilege degradation"
                ),
            ));
        }
        if let Some(sp) = &cfg.proxy.system_proxy
            && !remaining_inbounds.contains(sp.inbound.as_str())
        {
            let missing = sp.inbound.clone();
            cfg.proxy.system_proxy = None;
            mutated = true;
            warnings.push(RuntimeWarning::privilege(
                "priv.system_proxy.inbound_removed",
                "system-proxy",
                "proxy.system-proxy",
                ["CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE"],
                "disable",
                Some(format!("inbound:{missing}")),
                Some("disabled".to_owned()),
                format!(
                    "proxy.system-proxy disabled because its referenced inbound '{missing}' was skipped by privilege degradation"
                ),
            ));
        }
    }

    // 4. TUN & kernel auto-routing.
    if let Some(tun) = &mut cfg.proxy.tun {
        if caps.inherited_tun_fd {
            if has_host_managed_tun_routing(&tun.options) {
                match policy.tun {
                    TunPrivilegePolicy::Error => {
                        bail!(
                            "proxy.tun has host-managed routing options enabled under inherited VpnService tun_fd; remove them or set config.on-unprivileged.tun: strip-route | disable"
                        );
                    }
                    TunPrivilegePolicy::StripRoute | TunPrivilegePolicy::Disable => {
                        mutated = true;
                        clear_host_managed_tun_routing(&mut tun.options);
                        warnings.push(RuntimeWarning::privilege(
                            "priv.tun.strip_route",
                            "tun",
                            "proxy.tun",
                            ["CAP_NET_ADMIN"],
                            "strip-route",
                            Some("auto-route/redirect/exclude".to_owned()),
                            Some("host-managed (inherited tun_fd)".to_owned()),
                            "stripped host-managed routing options from proxy.tun for inherited VpnService tun_fd",
                        ));
                    }
                }
            }
        } else if !caps.can_open_tun() {
            // Wrong options are an error even if TUN is then left out.
            tun.options.addresses()?;
            match policy.tun {
                TunPrivilegePolicy::Error | TunPrivilegePolicy::StripRoute => {
                    bail!(
                        "proxy.tun requires CAP_NET_ADMIN and /dev/net/tun (or an inherited VpnService tun_fd); set config.on-unprivileged.tun: disable to start without TUN"
                    );
                }
                TunPrivilegePolicy::Disable => {
                    mutated = true;
                    cfg.proxy.tun = None;
                    warnings.push(RuntimeWarning::privilege(
                        "priv.tun.disable",
                        "tun",
                        "proxy.tun",
                        ["CAP_NET_ADMIN", "/dev/net/tun"],
                        "disable",
                        Some("enabled".to_owned()),
                        Some("disabled".to_owned()),
                        "proxy.tun disabled because CAP_NET_ADMIN or /dev/net/tun is unavailable",
                    ));
                }
            }
        }
    }

    // 5. Socket binding (`interface-name` -> SO_BINDTODEVICE / IP_UNICAST_IF, `routing-mark` -> SO_MARK).
    let mut cleared_inbound_ifaces: Vec<Option<String>> = vec![None; cfg.inbounds.len()];
    let mut any_inbound_iface_cleared = false;
    for (scope, cleared_slot, node) in cfg
        .inbounds
        .iter_mut()
        .zip(&mut cleared_inbound_ifaces)
        .map(|(i, slot)| ("inbound", Some(slot), &mut i.node))
        .chain(cfg.outbounds.iter_mut().map(|o| ("outbound", None, o)))
    {
        if let Some(iface) = node.interface_name.clone()
            && !caps.can_bind_interface
        {
            match policy.socket_bind {
                SocketBindPrivilegePolicy::Error => {
                    bail!(
                        "{scope} '{}' sets interface-name '{iface}' (SO_BINDTODEVICE) which requires CAP_NET_RAW; set config.on-unprivileged.socket-bind: ignore",
                        node.name
                    );
                }
                SocketBindPrivilegePolicy::Ignore => {
                    mutated = true;
                    node.interface_name = None;
                    if let Some(slot) = cleared_slot {
                        *slot = Some(iface.clone());
                        any_inbound_iface_cleared = true;
                    }
                    warnings.push(RuntimeWarning::privilege(
                        "priv.socket_bind.ignore_interface",
                        "socket-bind",
                        format!("{scope}:{}", node.name),
                        ["CAP_NET_RAW"],
                        "ignore",
                        Some(format!("interface-name={iface}")),
                        None,
                        format!(
                            "{scope} '{}' ignored interface-name '{iface}' because CAP_NET_RAW is unavailable",
                            node.name
                        ),
                    ));
                }
            }
        }
        if let Some(mark) = node.routing_mark
            && mark != 0
            && !caps.can_routing_mark()
        {
            let (reason, req_cap) = if !caps.linux_so_mark {
                (
                    "SO_MARK is supported only on Linux and Android",
                    "linux_so_mark",
                )
            } else {
                ("CAP_NET_ADMIN is unavailable", "CAP_NET_ADMIN")
            };
            match policy.socket_bind {
                SocketBindPrivilegePolicy::Error => {
                    bail!(
                        "{scope} '{}' sets routing-mark {mark} which cannot be applied ({reason}); set config.on-unprivileged.socket-bind: ignore",
                        node.name
                    );
                }
                SocketBindPrivilegePolicy::Ignore => {
                    mutated = true;
                    node.routing_mark = None;
                    warnings.push(RuntimeWarning::privilege(
                        "priv.socket_bind.ignore_mark",
                        "socket-bind",
                        format!("{scope}:{}", node.name),
                        [req_cap],
                        "ignore",
                        Some(format!("routing-mark={mark}")),
                        None,
                        format!(
                            "{scope} '{}' ignored routing-mark {mark} because {reason}",
                            node.name
                        ),
                    ));
                }
            }
        }
    }
    if any_inbound_iface_cleared {
        let mut post_bind_ports = PortTracker::default();
        if cfg.dns.enable {
            let _ = post_bind_ports.try_reserve(
                None,
                cfg.dns.listen.ip(),
                true,
                true,
                cfg.dns.listen.port(),
            );
        }
        if cfg.api.enable {
            let _ = post_bind_ports.try_reserve(
                None,
                cfg.api.listen.ip(),
                true,
                false,
                cfg.api.listen.port(),
            );
        }
        for (idx, ib) in cfg.inbounds.iter().enumerate() {
            if post_bind_ports.try_reserve_inbound(ib)?.is_err() {
                let cur_iface = cleared_inbound_ifaces[idx].as_deref().unwrap_or("<none>");
                if let Some(prev) = (0..idx).find(|&prev| {
                    let mut pair = PortTracker::default();
                    let _ = pair.try_reserve_inbound(&cfg.inbounds[prev]);
                    !matches!(pair.try_reserve_inbound(ib), Ok(Ok(())))
                }) {
                    let prev_ib = &cfg.inbounds[prev];
                    let prev_iface = cleared_inbound_ifaces[prev].as_deref().unwrap_or("<none>");
                    bail!(
                        "cannot ignore interface-name on inbound '{}' ({}, interface-name '{}'): without CAP_NET_RAW, its listen port conflicts with inbound '{}' ({}, interface-name '{}')",
                        ib.node.name,
                        ib.listen,
                        cur_iface,
                        prev_ib.node.name,
                        prev_ib.listen,
                        prev_iface,
                    );
                }
                bail!(
                    "cannot ignore interface-name on inbound '{}' ({}, interface-name '{}'): without CAP_NET_RAW, its listen port conflicts with another listener",
                    ib.node.name,
                    ib.listen,
                    cur_iface,
                );
            }
        }
    }
    if let Some(iface) = cfg.dns.interface_name.clone()
        && !caps.can_bind_interface
    {
        match policy.socket_bind {
            SocketBindPrivilegePolicy::Error => {
                bail!(
                    "dns.interface-name '{iface}' (SO_BINDTODEVICE) requires CAP_NET_RAW; set config.on-unprivileged.socket-bind: ignore"
                );
            }
            SocketBindPrivilegePolicy::Ignore => {
                mutated = true;
                cfg.dns.interface_name = None;
                warnings.push(RuntimeWarning::privilege(
                    "priv.socket_bind.ignore_interface",
                    "socket-bind",
                    "dns",
                    ["CAP_NET_RAW"],
                    "ignore",
                    Some(format!("interface-name={iface}")),
                    None,
                    format!(
                        "dns ignored interface-name '{iface}' because CAP_NET_RAW is unavailable"
                    ),
                ));
            }
        }
    }

    // 6. ICMP forwarding (`forward-icmp`).
    if let Some(tun) = &mut cfg.proxy.tun {
        // Whether a rule sends pings to a direct outbound is only known when there is one.
        let missing = tun.options.forward_icmp == ForwardIcmp::Route && !caps.can_icmp_direct();
        if missing {
            let (orig_mode, req_caps) = ("route".to_owned(), vec!["CAP_NET_RAW"]);
            match policy.icmp {
                IcmpPrivilegePolicy::Error => {
                    bail!(
                        "proxy.tun.forward-icmp '{orig_mode}' requires {:?}; set config.on-unprivileged.icmp: local | blackhole",
                        req_caps
                    );
                }
                IcmpPrivilegePolicy::Local => {
                    mutated = true;
                    tun.options.forward_icmp = ForwardIcmp::Local;
                    warnings.push(RuntimeWarning::privilege(
                        "priv.icmp.local",
                        "icmp",
                        "proxy.tun.forward-icmp",
                        req_caps,
                        "local",
                        Some(orig_mode.clone()),
                        Some("local".to_owned()),
                        format!(
                            "proxy.tun.forward-icmp degraded from '{orig_mode}' to 'local' (in-stack echo reply)"
                        ),
                    ));
                }
                IcmpPrivilegePolicy::Blackhole => {
                    mutated = true;
                    tun.options.forward_icmp = ForwardIcmp::Blackhole;
                    warnings.push(RuntimeWarning::privilege(
                        "priv.icmp.blackhole",
                        "icmp",
                        "proxy.tun.forward-icmp",
                        req_caps,
                        "blackhole",
                        Some(orig_mode.clone()),
                        Some("blackhole".to_owned()),
                        format!(
                            "proxy.tun.forward-icmp degraded from '{orig_mode}' to 'blackhole'"
                        ),
                    ));
                }
            }
        }
    }

    // 7. `tcp-congestion` needs per-socket TCP_CONGESTION (Linux and Android). There a
    // missing eBPF or kernel algorithm falls back at connect time, so keep the setting. On
    // Windows a driver does it, for connections that we open.
    if !caps.linux_tcp_cc {
        let explicit_tcp_cc_error =
            cfg.config.on_unprivileged.tcp_cc == Some(TcpCcPrivilegePolicy::Error);
        for (scope, node) in cfg
            .inbounds
            .iter_mut()
            .map(|i| ("inbound", &mut i.node))
            .chain(cfg.outbounds.iter_mut().map(|o| ("outbound", o)))
        {
            if !node.has_tcp_congestion() || (scope == "outbound" && caps.windows_tcp_cc_driver) {
                continue;
            }
            let effective_policy = match policy.tcp_cc {
                TcpCcPrivilegePolicy::Error
                    if !explicit_tcp_cc_error && node.has_default_dirtls_tcp_congestion() =>
                {
                    TcpCcPrivilegePolicy::KernelDefault
                }
                other => other,
            };
            match effective_policy {
                TcpCcPrivilegePolicy::Error => {
                    let needs = match scope {
                        _ if !caps.windows_ftcp => "Linux, Android or Windows",
                        "inbound" => "Linux or Android, as Windows supports it on outbounds only",
                        _ if caps.net_admin => "tcp-cc-win.sys next to calibox-core.exe",
                        _ => "administrator rights and tcp-cc-win.sys next to calibox-core.exe",
                    };
                    bail!(
                        "{scope} '{}' configures tcp-congestion, which needs {needs}; set config.on-unprivileged.tcp-cc: kernel-default",
                        node.name
                    );
                }
                TcpCcPrivilegePolicy::KernelDefault => {
                    if node.clear_tcp_congestion() {
                        mutated = true;
                        warnings.push(RuntimeWarning::privilege(
                            "priv.tcp_cc.kernel_default",
                            "tcp-cc",
                            format!("{scope}:{}", node.name),
                            ["linux_tcp_cc"],
                            "kernel-default",
                            Some("tcp-congestion".to_owned()),
                            Some("kernel-default".to_owned()),
                            format!(
                                "{scope} '{}' cleared tcp-congestion and fell back to system default because per-socket TCP_CONGESTION is unavailable",
                                node.name
                            ),
                        ));
                    }
                }
            }
        }
    }

    // 8. Warn early when `direct-lab` enables `syn-bait` (`fail-open: false`) without platform or driver support.
    if !caps.can_syn_bait() {
        let (req_caps, needs): (&[&str], &str) = match () {
            _ if caps.windows_ftcp && caps.net_admin => (
                &["windows_windivert"],
                "WinDivert.dll and WinDivert64.sys next to calibox-core.exe",
            ),
            _ if caps.windows_ftcp => (
                &["net_admin", "windows_windivert"],
                "administrator rights and WinDivert.dll and WinDivert64.sys next to calibox-core.exe",
            ),
            _ if caps.linux_kernel_ebpf => {
                (&["CAP_BPF", "CAP_NET_ADMIN"], "CAP_BPF and CAP_NET_ADMIN")
            }
            _ => (&["linux_kernel_ebpf"], "Linux eBPF or Windows WinDivert"),
        };
        for node in &cfg.outbounds {
            if syn_bait_fail_open(node) == Some(false) {
                warnings.push(RuntimeWarning::privilege(
                    "priv.syn_bait.unsupported",
                    "syn-bait",
                    format!("outbound:{}", node.name),
                    req_caps.iter().copied(),
                    "warn",
                    Some("syn-bait (fail-open: false)".to_owned()),
                    None,
                    format!(
                        "outbound '{}' enables direct-lab syn-bait (fail-open: false), which requires {needs} and will fail at dial time",
                        node.name
                    ),
                ));
            }
        }
    }

    if mutated {
        if cfg.inbounds.is_empty() {
            bail!(
                "all inbounds were removed by config.on-unprivileged degradation; no listener remains"
            );
        }
        cfg.validate()?;
    }
    for note in cfg.settle_ftcp_modes(caps)? {
        tracing::info!("{note}");
    }

    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::path::Path;

    fn parse_cfg(yaml: &str) -> Config {
        Config::parse(Path::new("/etc/calibox/test.yaml"), yaml).unwrap()
    }

    #[test]
    fn default_error_rejects_unprivileged_features() {
        let mut cfg = parse_cfg(
            r#"
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
outbounds:
  - name: node-mimic
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
route: ['MATCH,node-mimic']
"#,
        );
        let linux_unpriv = Capabilities {
            linux_kernel_ebpf: true,
            linux_ftcp_tun: true,
            ..Capabilities::unprivileged(false)
        };
        let err = apply_unprivileged_policy(&mut cfg, &linux_unpriv)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("adtp-ftcp") && err.contains("CAP_BPF"),
            "{err}"
        );
        assert!(err.contains("on-unprivileged"));

        let host_err = apply_unprivileged_policy(&mut cfg, &Capabilities::unprivileged(false))
            .unwrap_err()
            .to_string();
        assert!(
            host_err.contains("adtp-ftcp") && host_err.contains("on-unprivileged"),
            "{host_err}"
        );

        // Full caps passes with zero warnings.
        assert!(
            apply_unprivileged_policy(&mut cfg, &Capabilities::all())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn adtp_fallback_udp_and_tcp_with_port_formula_and_disable() {
        let mut cfg_udp = parse_cfg(
            r#"
config:
  on-unprivileged:
    default: error
    adtp-ftcp:
      action: fallback-udp
      port: "x + 1000"
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
outbounds:
  - name: node-mimic
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
        driver-iface: eth0
        ebpf-object: built-in
route: ['MATCH,node-mimic']
"#,
        );
        let warns =
            apply_unprivileged_policy(&mut cfg_udp, &Capabilities::unprivileged(false)).unwrap();
        assert_eq!(warns.len(), 1);
        assert_eq!(warns[0].action, "fallback-udp");
        assert_eq!(
            cfg_udp.outbounds[0].adtp_transport().map(|t| t.name),
            Some("adtp-udp")
        );
        assert_eq!(cfg_udp.outbounds[0].server_port(), Some(1443));

        let mut cfg_tcp = parse_cfg(
            r#"
config:
  on-unprivileged:
    adtp-ftcp:
      action: fallback-tcp
      port: "x + 2000"
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
outbounds:
  - name: node-tun
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-name: adtp0
route: ['MATCH,node-tun']
"#,
        );
        let warns_tcp =
            apply_unprivileged_policy(&mut cfg_tcp, &Capabilities::unprivileged(false)).unwrap();
        assert_eq!(warns_tcp.len(), 1);
        assert_eq!(warns_tcp[0].action, "fallback-tcp");
        assert_eq!(cfg_tcp.outbounds[0].transport_type(), Some("tcp"));
        assert_eq!(cfg_tcp.outbounds[0].server_port(), Some(2443));

        let with_modes = |modes: &str| {
            parse_cfg(&format!(
                r#"
inbounds:
  - {{ name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }}
outbounds:
  - name: node
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
    transport: {{ type: adtp-ftcp, config: {{ ftcp-mode: {modes} }} }}
route: ['MATCH,node']
"#
            ))
        };
        let none = Capabilities {
            linux_kernel_ebpf: true,
            linux_ftcp_tun: true,
            ..Capabilities::unprivileged(false)
        };
        let error = |modes: &str, caps: &Capabilities| {
            let error = apply_unprivileged_policy(&mut with_modes(modes), caps).unwrap_err();
            error.to_string()
        };
        // Every mode that the node may use is named with its needs.
        let auto = error("auto", &none);
        for need in ["raw needs CAP_NET_RAW", "driver needs CAP_BPF", "tun needs"] {
            assert!(auto.contains(need), "{auto}");
        }
        let raw = error("raw", &none);
        assert!(
            raw.contains("CAP_NET_RAW") && !raw.contains("CAP_BPF"),
            "{raw}"
        );
        // Another system: more privileges would not help.
        let other = Capabilities::conservative(false);
        let other = error("auto", &other);
        assert!(
            other.contains("only supported on Linux") && !other.contains("CAP_"),
            "{other}"
        );
        // Windows has the driver only, and an administrator may still lack its files.
        let elevated = Capabilities::from_windows_elevation(true, false);
        let mut cfg = with_modes("auto");
        assert!(
            apply_unprivileged_policy(&mut cfg, &elevated)
                .unwrap()
                .is_empty()
        );
        let modes = cfg.outbounds[0].ftcp_modes().unwrap().unwrap();
        assert_eq!(modes, FtcpMode::Driver.into());
        for (modes, caps, needs) in [
            ("raw", elevated, "raw needs Linux"),
            (
                "driver",
                Capabilities::from_windows_elevation(false, false),
                "driver needs administrator rights",
            ),
            (
                "auto",
                Capabilities {
                    windows_ftcp_driver: false,
                    ..elevated
                },
                "driver needs WinDivert or ftcp-win.sys",
            ),
        ] {
            let error = error(modes, &caps);
            assert!(error.contains(needs) && !error.contains("CAP_"), "{error}");
        }

        // One usable mode is enough.
        let only_tun = Capabilities {
            net_admin: true,
            tun_device: true,
            ..none
        };
        let mut cfg = with_modes("auto");
        assert!(
            apply_unprivileged_policy(&mut cfg, &only_tun)
                .unwrap()
                .is_empty()
        );
        let modes = cfg.outbounds[0].ftcp_modes().unwrap().unwrap();
        assert_eq!(modes, FtcpMode::Tun.into());
        assert!(apply_unprivileged_policy(&mut with_modes("[raw, driver]"), &only_tun).is_err());

        let mut cfg_dis = parse_cfg(
            r#"
config:
  on-unprivileged:
    adtp-ftcp: disable
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
outbounds:
  - name: node-mimic
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
route: ['MATCH,node-mimic']
"#,
        );
        let warns_dis =
            apply_unprivileged_policy(&mut cfg_dis, &Capabilities::unprivileged(false)).unwrap();
        assert_eq!(warns_dis.len(), 1);
        assert_eq!(warns_dis[0].action, "disable");
        assert!(cfg_dis.outbounds[0].disabled_reason().is_some());
    }

    #[test]
    fn privileged_port_formula_remap_and_tun_tproxy_socket_icmp_degrade() {
        let mut cfg = parse_cfg(
            r#"
config:
  on-unprivileged:
    default: degrade
    privileged-port: "x + 1000"
api:
  enable: true
  listen: 127.0.0.1:80
dns:
  enable: true
  listen: 127.0.0.1:53
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:443, interface-name: eth0 }
  - { name: tproxy-in, type: tproxy, listen: 127.0.0.1:7893 }
outbounds:
  - { name: direct-mark, type: direct, routing-mark: 100 }
proxy:
  tun:
    inbound: mixed-in
    auto-route: true
    forward-icmp: route
route: ['MATCH,direct-mark']
"#,
        );
        let warns =
            apply_unprivileged_policy(&mut cfg, &Capabilities::unprivileged(false)).unwrap();
        assert_eq!(cfg.api.listen.port(), 1080);
        assert_eq!(cfg.dns.listen.port(), 1053);
        assert_eq!(cfg.inbounds.len(), 1);
        assert_eq!(cfg.inbounds[0].listen.port(), 1443);
        assert!(cfg.inbounds[0].node.interface_name.is_none());
        assert!(cfg.outbounds[0].routing_mark.is_none());
        assert!(cfg.proxy.tun.is_none());
        assert!(warns.iter().any(|w| w.code == "priv.tproxy.skip"));
        assert!(warns.iter().any(|w| w.code == "priv.tun.disable"));
        assert!(
            warns
                .iter()
                .any(|w| w.code == "priv.port.remap" && w.target == "api")
        );
        assert!(
            warns
                .iter()
                .any(|w| w.code == "priv.port.remap" && w.target == "dns")
        );
        assert!(
            warns
                .iter()
                .any(|w| w.code == "priv.socket_bind.ignore_interface")
        );
        assert!(
            warns
                .iter()
                .any(|w| w.code == "priv.socket_bind.ignore_mark")
        );

        // Inherited VpnService tun_fd strips host-managed routes and degrades ICMP.
        let mut vpn_cfg = parse_cfg(
            r#"
config:
  on-unprivileged:
    default: degrade
    tun: strip-route
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
proxy:
  tun:
    inbound: mixed-in
    auto-route: true
    strict-route: true
    forward-icmp: route
route: ['MATCH,DIRECT']
"#,
        );
        let vpn_warns =
            apply_unprivileged_policy(&mut vpn_cfg, &Capabilities::unprivileged(true)).unwrap();
        let tun = vpn_cfg.proxy.tun.as_ref().unwrap();
        assert!(!tun.options.auto_route);
        assert!(!tun.options.strict_route);
        assert_eq!(tun.options.forward_icmp, ForwardIcmp::Local);
        assert!(vpn_warns.iter().any(|w| w.code == "priv.tun.strip_route"));
        assert!(vpn_warns.iter().any(|w| w.code == "priv.icmp.local"));
    }

    #[test]
    fn h1_fallback_tcp_blocks_plaintext_and_backfills_adtp_server_addr() {
        // 1. Plaintext VLESS outbound & inbound without outer TLS/Reality must refuse fallback-tcp.
        let mut cfg_plain = parse_cfg(
            r#"
config:
  on-unprivileged:
    adtp-ftcp:
      action: fallback-tcp
      port: "x + 1000"
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
  - name: plain-vless-in
    type: vless
    listen: 127.0.0.1:8443
    users:
      - { name: u1, uuid: 11111111-1111-1111-1111-111111111111 }
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
outbounds:
  - name: plain-vless-out
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
route: ['MATCH,plain-vless-out']
"#,
        );
        let warns =
            apply_unprivileged_policy(&mut cfg_plain, &Capabilities::unprivileged(false)).unwrap();
        assert!(
            cfg_plain.outbounds[0].disabled_reason().is_some(),
            "plaintext outbound must be disabled instead of downgraded to plain TCP"
        );
        assert_eq!(
            cfg_plain.inbounds.len(),
            1,
            "plaintext inbound must be skipped instead of downgraded to plain TCP"
        );
        assert_eq!(cfg_plain.inbounds[0].node.name, "mixed-in");
        assert!(warns.iter().any(|w| {
            w.code == "priv.adtp_ftcp.fallback_tcp_blocked"
                && w.target == "outbound:plain-vless-out"
                && w.action == "disable"
        }));
        assert!(warns.iter().any(|w| {
            w.code == "priv.adtp_ftcp.fallback_tcp_blocked"
                && w.target == "inbound:plain-vless-in"
                && w.action == "skip"
        }));

        // 2. Encrypted outbound with ADTP server-addr backfills server host & uses adtp_server_addr port priority.
        let mut cfg_enc = parse_cfg(
            r#"
config:
  on-unprivileged:
    adtp-ftcp:
      action: fallback-tcp
      port: "x + 1000"
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
outbounds:
  - name: ss-adtp
    type: ss
    cipher: aes-128-gcm
    password: secret
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
        server-addr: "198.51.100.7:8443"
route: ['MATCH,ss-adtp']
"#,
        );
        let warns_enc =
            apply_unprivileged_policy(&mut cfg_enc, &Capabilities::unprivileged(false)).unwrap();
        assert_eq!(warns_enc.len(), 1);
        assert_eq!(warns_enc[0].action, "fallback-tcp");
        assert_eq!(cfg_enc.outbounds[0].transport_type(), Some("tcp"));
        assert_eq!(
            cfg_enc.outbounds[0]
                .option("server")
                .and_then(Value::as_str),
            Some("198.51.100.7")
        );
        assert_eq!(cfg_enc.outbounds[0].server_port(), Some(9443));
    }

    #[test]
    fn h1_inbound_fallback_no_double_remap_and_conflict_handling() {
        // Privileged ADTP inbound with formula `x + 1000` (443 -> 1443) must NOT be double-remapped by Step 3.
        let mut cfg = parse_cfg(
            r#"
config:
  on-unprivileged:
    default: degrade
    privileged-port: "x + 10000"
    adtp-ftcp:
      action: fallback-udp
      port: "x + 1000"
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
  - name: adtp-in
    type: ss
    listen: 127.0.0.1:443
    cipher: aes-128-gcm
    password: secret
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
route: ['MATCH,DIRECT']
"#,
        );
        let warns =
            apply_unprivileged_policy(&mut cfg, &Capabilities::unprivileged(false)).unwrap();
        let adtp_in = cfg
            .inbounds
            .iter()
            .find(|i| i.node.name == "adtp-in")
            .unwrap();
        assert_eq!(adtp_in.listen.port(), 1443);
        assert_eq!(
            adtp_in.node.adtp_transport().map(|t| t.name),
            Some("adtp-udp")
        );
        assert_eq!(
            warns
                .iter()
                .filter(|w| w.target == "inbound:adtp-in")
                .count(),
            1
        );

        // Inbound ADTP fallback colliding with an existing UDP listener is skipped under on-conflict: skip.
        let mut cfg_conflict = parse_cfg(
            r#"
config:
  on-unprivileged:
    privileged-port:
      formula: "x + 10000"
      on-conflict: skip
    adtp-ftcp:
      action: fallback-udp
      port: "x + 7447"
inbounds:
  - { name: ss-udp, type: ss, listen: 0.0.0.0:7890, cipher: aes-128-gcm, password: secret }
  - name: adtp-in
    type: ss
    listen: 127.0.0.1:443
    cipher: aes-128-gcm
    password: secret
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
route: ['MATCH,DIRECT']
"#,
        );
        let warns_c =
            apply_unprivileged_policy(&mut cfg_conflict, &Capabilities::unprivileged(false))
                .unwrap();
        assert_eq!(cfg_conflict.inbounds.len(), 1);
        assert_eq!(cfg_conflict.inbounds[0].node.name, "ss-udp");
        assert!(
            warns_c
                .iter()
                .any(|w| w.code == "priv.port.conflict_skip" && w.target == "inbound:adtp-in")
        );
    }

    #[test]
    fn m6_and_l4b_tcp_cc_dns_iface_tun_mark_dangling_refs_and_hy2_hop_ports() {
        // 1. policy.tcp_cc: Error bails, KernelDefault clears eBPF tcp-congestion.
        let yaml_cc = r#"
config:
  on-unprivileged:
    tcp-cc: error
inbounds:
  - name: vless-in
    type: vless
    listen: 127.0.0.1:8443
    tcp-congestion: bbr
    users:
      - { name: u1, uuid: 11111111-1111-1111-1111-111111111111 }
outbounds:
  - name: vless-out
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tcp-congestion: bbr
  - name: DIRECT
    type: direct
    tcp-congestion: { bbr-profile: aggressive }
route: ['MATCH,vless-out']
"#;
        let mut no_ebpf = Capabilities::all();
        no_ebpf.linux_kernel_ebpf = false;
        // Android: no eBPF, but a kernel algorithm may be loaded at any time.
        let mut cfg_cc_android = parse_cfg(yaml_cc);
        assert!(
            apply_unprivileged_policy(&mut cfg_cc_android, &no_ebpf)
                .unwrap()
                .is_empty()
        );
        assert!(cfg_cc_android.outbounds[0].has_tcp_congestion());

        no_ebpf.linux_tcp_cc = false;
        let mut cfg_cc_err = parse_cfg(yaml_cc);
        assert!(apply_unprivileged_policy(&mut cfg_cc_err, &no_ebpf).is_err());

        let mut cfg_cc_ok = parse_cfg(&yaml_cc.replace("tcp-cc: error", "tcp-cc: kernel-default"));
        let cc_warns = apply_unprivileged_policy(&mut cfg_cc_ok, &no_ebpf).unwrap();
        assert!(!cfg_cc_ok.inbounds[0].node.has_tcp_congestion());
        assert!(!cfg_cc_ok.outbounds[0].has_tcp_congestion());
        assert!(!cfg_cc_ok.outbounds[1].has_tcp_congestion());
        assert_eq!(
            cc_warns
                .iter()
                .filter(|w| w.code == "priv.tcp_cc.kernel_default")
                .count(),
            3
        );

        // 2. dns.interface-name is ignored. The unused TUN routing-mark needs no privilege.
        let mut cfg_l4b = parse_cfg(
            r#"
config:
  on-unprivileged:
    default: degrade
    tun: strip-route
    socket-bind: ignore
dns:
  enable: true
  listen: 127.0.0.1:1053
  interface-name: eth0
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
proxy:
  tun:
    inbound: mixed-in
    auto-route: false
    linux: { auto-redirect: false, routing-mark: 1234 }
route: ['MATCH,DIRECT']
"#,
        );
        let l4b_warns =
            apply_unprivileged_policy(&mut cfg_l4b, &Capabilities::unprivileged(true)).unwrap();
        assert!(cfg_l4b.dns.interface_name.is_none());
        assert!(cfg_l4b.proxy.tun.is_some());
        assert!(
            l4b_warns
                .iter()
                .any(|w| w.code == "priv.socket_bind.ignore_interface" && w.target == "dns")
        );
        assert!(l4b_warns.iter().all(|w| w.target != "proxy.tun"));

        // Wrong TUN options are reported even if TUN would be left out.
        for (options, valid) in [
            ("stack: smoltcp", true),
            ("stack: mixed", !cfg!(target_os = "macos")),
            ("stack: mixed, addresses: []", false),
            ("auto-route: true, addresses: []", false),
        ] {
            let mut cfg = parse_cfg(&format!(
                r#"
config: {{ on-unprivileged: {{ tun: disable }} }}
inbounds: [{{ name: app, type: mixed, listen: '127.0.0.1:7890' }}]
proxy: {{ tun: {{ inbound: app, {options} }} }}
route: ['MATCH,DIRECT']
"#
            ));
            let result = apply_unprivileged_policy(&mut cfg, &Capabilities::unprivileged(false));
            assert_eq!(result.is_ok(), valid, "{options}");
        }

        // 3. Removed inbound referenced by proxy.tun and proxy.system-proxy disables both cleanly.
        let mut cfg_dangling = parse_cfg(
            r#"
config:
  on-unprivileged:
    default: degrade
    privileged-port: skip
inbounds:
  - { name: priv-mixed, type: mixed, listen: 127.0.0.1:80 }
  - { name: keep-mixed, type: mixed, listen: 127.0.0.1:7890 }
proxy:
  tun:
    inbound: priv-mixed
  system-proxy:
    inbound: priv-mixed
route: ['MATCH,DIRECT']
"#,
        );
        let mut caps_only_no_bind = Capabilities::all();
        caps_only_no_bind.net_bind_service = false;
        let d_warns = apply_unprivileged_policy(&mut cfg_dangling, &caps_only_no_bind).unwrap();
        assert!(cfg_dangling.proxy.tun.is_none());
        assert!(cfg_dangling.proxy.system_proxy.is_none());
        assert!(d_warns.iter().any(|w| w.code == "priv.tun.inbound_removed"));
        assert!(
            d_warns
                .iter()
                .any(|w| w.code == "priv.system_proxy.inbound_removed")
        );

        // 4. Protocol/IP-aware port tracker + HY2 hop-ports conflict detection.
        let mut cfg_hy2 = parse_cfg(
            r#"
config:
  on-unprivileged:
    privileged-port:
      formula: "x + 10000"
      on-conflict: skip
api:
  enable: true
  listen: 127.0.0.1:55
dns:
  enable: true
  listen: 127.0.0.1:53
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.2:10055 }
  - name: hy2-in
    type: hy2
    listen: 0.0.0.0:1443
    ext: { hop-ports: "10050-10060" }
    users:
      - { name: u1, password: secret }
    tls:
      certs: [{ cert-file: /tmp/cert.pem, key-file: /tmp/key.pem }]
route: ['MATCH,DIRECT']
"#,
        );
        let h_warns = apply_unprivileged_policy(&mut cfg_hy2, &caps_only_no_bind).unwrap();
        // API (TCP-only on 127.0.0.1:55 -> 10055) does NOT collide with UDP hop-ports 10050-10060
        // nor with TCP on distinct IP 127.0.0.2:10055!
        assert!(cfg_hy2.api.enable);
        assert_eq!(cfg_hy2.api.listen.port(), 10055);
        // DNS (TCP+UDP on 127.0.0.1:53 -> 10053) DOES collide with wildcard 0.0.0.0 UDP hop-ports 10050-10060!
        assert!(!cfg_hy2.dns.enable);
        assert!(
            h_warns
                .iter()
                .any(|w| w.code == "priv.port.conflict_skip" && w.target == "dns")
        );
    }

    #[test]
    fn windows_privilege_boundaries_tproxy_bind_mark_tcp_cc_and_syn_bait() {
        let win_admin = Capabilities::from_windows_elevation(true, false);
        let win_user = Capabilities::from_windows_elevation(false, false);

        // Elevated Windows still skips Linux-only tproxy under degrade and errors under default error.
        let tproxy_yaml = r#"
config:
  on-unprivileged:
    default: degrade
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
  - { name: tproxy-in, type: tproxy, listen: 127.0.0.1:7893 }
route: ['MATCH,DIRECT']
"#;
        let mut cfg_tproxy_ok = parse_cfg(tproxy_yaml);
        let warns = apply_unprivileged_policy(&mut cfg_tproxy_ok, &win_admin).unwrap();
        assert_eq!(cfg_tproxy_ok.inbounds.len(), 1);
        assert!(warns.iter().any(|w| w.code == "priv.tproxy.skip"));
        let mut cfg_tproxy_err =
            parse_cfg(&tproxy_yaml.replace("default: degrade", "default: error"));
        assert!(apply_unprivileged_policy(&mut cfg_tproxy_err, &win_admin).is_err());

        // Non-elevated Windows keeps interface-name (IP_UNICAST_IF needs no elevation),
        // while elevated Windows rejects/degrades routing-mark (no SO_MARK on Windows).
        let bind_yaml = r#"
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
outbounds:
  - { name: direct-wlan, type: direct, interface-name: "WLAN" }
route: ['MATCH,direct-wlan']
"#;
        let mut cfg_wlan = parse_cfg(bind_yaml);
        let wlan_warns = apply_unprivileged_policy(&mut cfg_wlan, &win_user).unwrap();
        assert!(wlan_warns.is_empty());
        assert_eq!(
            cfg_wlan.outbounds[0].interface_name.as_deref(),
            Some("WLAN")
        );

        let mark_yaml = r#"
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
outbounds:
  - { name: direct-mark, type: direct, routing-mark: 100 }
route: ['MATCH,direct-mark']
"#;
        assert!(apply_unprivileged_policy(&mut parse_cfg(mark_yaml), &win_admin).is_err());
        let mut cfg_mark_ok = parse_cfg(&mark_yaml.replace(
            "inbounds:",
            "config: { on-unprivileged: { socket-bind: ignore } }\ninbounds:",
        ));
        let mark_warns = apply_unprivileged_policy(&mut cfg_mark_ok, &win_admin).unwrap();
        assert!(cfg_mark_ok.outbounds[0].routing_mark.is_none());
        assert!(
            mark_warns
                .iter()
                .any(|w| w.code == "priv.socket_bind.ignore_mark")
        );

        // Windows catches `prefer: kernel` tcp-congestion as well as eBPF.
        let cc_yaml = r#"
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
outbounds:
  - name: direct-cc
    type: direct
    tcp-congestion: { algorithm: bbr, prefer: kernel }
route: ['MATCH,direct-cc']
"#;
        // With the driver, outbounds keep it.
        let mut cfg_cc = parse_cfg(cc_yaml);
        assert!(
            apply_unprivileged_policy(&mut cfg_cc, &win_admin)
                .unwrap()
                .is_empty()
        );
        assert!(cfg_cc.outbounds[0].has_tcp_congestion());
        let no_driver = Capabilities {
            windows_tcp_cc_driver: false,
            ..win_admin
        };
        for (caps, needs) in [
            (&no_driver, "needs tcp-cc-win.sys"),
            (&win_user, "needs administrator rights"),
        ] {
            let error = apply_unprivileged_policy(&mut parse_cfg(cc_yaml), caps).unwrap_err();
            assert!(error.to_string().contains(needs), "{error}");
        }
        let mut cfg_cc_ok = parse_cfg(&cc_yaml.replace(
            "inbounds:",
            "config: { on-unprivileged: { tcp-cc: kernel-default } }\ninbounds:",
        ));
        let cc_warns = apply_unprivileged_policy(&mut cfg_cc_ok, &no_driver).unwrap();
        assert!(!cfg_cc_ok.outbounds[0].has_tcp_congestion());
        assert!(
            cc_warns
                .iter()
                .any(|w| w.code == "priv.tcp_cc.kernel_default")
        );

        // Elevated Windows with WinDivert suppresses priv.syn_bait.unsupported; missing WinDivert
        // or missing elevation emits a targeted non-fatal warning for fail-closed syn-bait.
        let syn_bait_yaml = r#"
inbounds:
  - { name: mixed-in, type: mixed, listen: 127.0.0.1:7890 }
outbounds:
  - { name: lab, type: direct-lab, syn-bait: true }
  - { name: lab-open, type: direct-lab, syn-bait: { fail-open: true } }
route: ['MATCH,lab']
"#;
        let admin_warns =
            apply_unprivileged_policy(&mut parse_cfg(syn_bait_yaml), &win_admin).unwrap();
        assert!(
            admin_warns
                .iter()
                .all(|w| w.code != "priv.syn_bait.unsupported")
        );

        let no_windivert = Capabilities {
            windows_windivert: false,
            ..win_admin
        };
        let no_wd_warns =
            apply_unprivileged_policy(&mut parse_cfg(syn_bait_yaml), &no_windivert).unwrap();
        assert_eq!(
            no_wd_warns
                .iter()
                .filter(|w| w.code == "priv.syn_bait.unsupported")
                .count(),
            1
        );
        assert!(no_wd_warns.iter().any(|w| {
            w.code == "priv.syn_bait.unsupported"
                && w.target == "outbound:lab"
                && w.message.contains("WinDivert.dll")
                && w.message.contains("WinDivert64.sys")
        }));

        let sb_warns = apply_unprivileged_policy(&mut parse_cfg(syn_bait_yaml), &win_user).unwrap();
        assert_eq!(
            sb_warns
                .iter()
                .filter(|w| w.code == "priv.syn_bait.unsupported")
                .count(),
            1
        );
        assert!(sb_warns.iter().any(|w| {
            w.code == "priv.syn_bait.unsupported"
                && w.target == "outbound:lab"
                && w.message.contains("administrator rights")
                && w.message.contains("WinDivert.dll")
        }));

        // Shadowsocks inbound & outbound tcp-congestion: Windows supports outbounds with driver,
        // while inbounds require Linux or Android (same error/degrade behavior as VLESS inbounds).
        let ss_cc_yaml = r#"
inbounds:
  - name: ss-in
    type: ss
    listen: 127.0.0.1:18388
    cipher: aes-128-gcm
    password: secret
    tcp-congestion: { algorithm: bbr }
outbounds:
  - name: ss-out
    type: ss
    server: 127.0.0.1
    port: 18388
    cipher: aes-128-gcm
    password: secret
    tcp-congestion: { algorithm: bbr, bbr-profile: aggressive }
route: ['MATCH,ss-out']
"#;
        let mut android_caps = Capabilities::all();
        android_caps.linux_kernel_ebpf = false;
        let mut ss_android = parse_cfg(ss_cc_yaml);
        assert!(
            apply_unprivileged_policy(&mut ss_android, &android_caps)
                .unwrap()
                .is_empty()
        );
        assert!(ss_android.inbounds[0].node.has_tcp_congestion());
        assert!(ss_android.outbounds[0].has_tcp_congestion());

        let win_in_err =
            apply_unprivileged_policy(&mut parse_cfg(ss_cc_yaml), &win_admin).unwrap_err();
        assert!(
            win_in_err.to_string().contains(
                "inbound 'ss-in' configures tcp-congestion, which needs Linux or Android, as Windows supports it on outbounds only"
            ),
            "{win_in_err}"
        );

        let ss_cc_degrade_yaml =
            format!("config: {{ on-unprivileged: {{ tcp-cc: kernel-default }} }}\n{ss_cc_yaml}");
        let mut ss_win_admin_ok = parse_cfg(&ss_cc_degrade_yaml);
        let ss_admin_warns = apply_unprivileged_policy(&mut ss_win_admin_ok, &win_admin).unwrap();
        assert!(!ss_win_admin_ok.inbounds[0].node.has_tcp_congestion());
        assert!(ss_win_admin_ok.outbounds[0].has_tcp_congestion());
        assert_eq!(
            ss_admin_warns
                .iter()
                .filter(|w| w.code == "priv.tcp_cc.kernel_default")
                .map(|w| w.target.as_str())
                .collect::<Vec<_>>(),
            vec!["inbound:ss-in"]
        );

        let mut ss_win_nodrv_ok = parse_cfg(&ss_cc_degrade_yaml);
        let ss_nodrv_warns = apply_unprivileged_policy(&mut ss_win_nodrv_ok, &no_driver).unwrap();
        assert!(!ss_win_nodrv_ok.inbounds[0].node.has_tcp_congestion());
        assert!(!ss_win_nodrv_ok.outbounds[0].has_tcp_congestion());
        assert_eq!(
            ss_nodrv_warns
                .iter()
                .filter(|w| w.code == "priv.tcp_cc.kernel_default")
                .count(),
            2
        );
    }

    #[test]
    fn port_tracker_respects_interface_name_and_explains_ignore_collisions() {
        // 1. With `can_bind_interface` (e.g. CAP_NET_RAW without CAP_NET_BIND_SERVICE),
        // two inbounds on separate interfaces may remap to the same unprivileged port
        // without falsely colliding with each other or with an existing listener on another NIC.
        let yaml_low = r#"
config:
  on-unprivileged:
    privileged-port: "x + 10000"
inbounds:
  - { name: lan-a, type: mixed, listen: 0.0.0.0:80, interface-name: eth0 }
  - { name: lan-b, type: mixed, listen: 0.0.0.0:80, interface-name: eth1 }
  - { name: lan-c, type: mixed, listen: 0.0.0.0:10080, interface-name: eth2 }
route: ['MATCH,DIRECT']
"#;
        let mut caps_bind_iface = Capabilities::unprivileged(false);
        caps_bind_iface.can_bind_interface = true;
        let mut cfg_ok = parse_cfg(yaml_low);
        let warns = apply_unprivileged_policy(&mut cfg_ok, &caps_bind_iface).unwrap();
        assert_eq!(cfg_ok.inbounds.len(), 3);
        assert_eq!(cfg_ok.inbounds[0].listen.port(), 10080);
        assert_eq!(cfg_ok.inbounds[1].listen.port(), 10080);
        assert_eq!(cfg_ok.inbounds[2].listen.port(), 10080);
        assert_eq!(
            cfg_ok.inbounds[0].node.interface_name.as_deref(),
            Some("eth0")
        );
        assert_eq!(
            cfg_ok.inbounds[1].node.interface_name.as_deref(),
            Some("eth1")
        );
        assert_eq!(
            warns.iter().filter(|w| w.code == "priv.port.remap").count(),
            2
        );

        // 2. Without `can_bind_interface`, `socket-bind: ignore` must NOT silently drop an inbound;
        // when clearing `interface-name` causes two inbounds to share a port, it fails with a
        // descriptive error naming both inbounds and their ignored interfaces.
        let yaml_ignore_collision = r#"
config:
  on-unprivileged:
    socket-bind: ignore
    privileged-port:
      formula: "x + 10000"
      on-conflict: skip
inbounds:
  - { name: lan-a, type: mixed, listen: 0.0.0.0:8080, interface-name: eth0 }
  - { name: lan-b, type: mixed, listen: 0.0.0.0:8080, interface-name: eth1 }
route: ['MATCH,DIRECT']
"#;
        let err = apply_unprivileged_policy(
            &mut parse_cfg(yaml_ignore_collision),
            &Capabilities::unprivileged(false),
        )
        .unwrap_err()
        .to_string();
        for expected in [
            "lan-b",
            "eth1",
            "lan-a",
            "eth0",
            "CAP_NET_RAW",
            "0.0.0.0:8080",
        ] {
            assert!(err.contains(expected), "{err}");
        }
    }

    #[test]
    fn dirtls_implicit_and_explicit_default_tcp_cc_behave_identically() {
        let build_dirtls = |unpriv_block: &str, cc_line: &str| {
            parse_cfg(&format!(
                r#"
{unpriv_block}
inbounds:
  - name: dirtls-in
    type: vless
    listen: 127.0.0.1:18443
    users:
      - {{ name: u1, uuid: 11111111-1111-1111-1111-111111111111 }}
    transport:
      type: reality
      config:
        flow: xtls-rprx-vision
        server-name: cover.example
        target: 127.0.0.1:443
        private-key: MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI
        {cc_line}
        ext:
          dirtls: {{ enable: true, secret: s }}
outbounds:
  - name: dirtls-out
    type: vless
    server: 127.0.0.1
    port: 18443
    uuid: 11111111-1111-1111-1111-111111111111
    transport:
      type: reality
      config:
        flow: xtls-rprx-vision-udp443
        server-name: cover.example
        public-key: MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI
        {cc_line}
        ext:
          dirtls: {{ enable: true, secret: s }}
route: ['MATCH,dirtls-out']
"#
            ))
        };

        let explicit_default_cc = "tcp-congestion: { algorithm: bbr, prefer: ebpf, bbr-profile: standard, warm-start: true, ecn: auto }";
        let unsupported = Capabilities::conservative(false);
        let win_user = Capabilities::from_windows_elevation(false, false);
        let win_admin = Capabilities::from_windows_elevation(true, false);

        // 1. Default `on-unprivileged` (no explicit `tcp-cc: error`) and explicit `kernel-default`
        // both start normally on unsupported platforms, emit `priv.tcp_cc.kernel_default`,
        // and write `{"algorithm": "system"}` — identically for omitted vs explicit default BBR.
        for unpriv in [
            "",
            "config: { on-unprivileged: error }",
            "config: { on-unprivileged: { tcp-cc: kernel-default } }",
            "config: { on-unprivileged: degrade }",
        ] {
            for caps in [&unsupported, &win_user] {
                let mut implicit_cfg = build_dirtls(unpriv, "");
                let mut explicit_cfg = build_dirtls(unpriv, explicit_default_cc);
                let w_imp = apply_unprivileged_policy(&mut implicit_cfg, caps).unwrap();
                let w_exp = apply_unprivileged_policy(&mut explicit_cfg, caps).unwrap();
                assert_eq!(w_imp, w_exp, "{unpriv}");
                assert_eq!(
                    w_imp
                        .iter()
                        .filter(|w| w.code == "priv.tcp_cc.kernel_default")
                        .count(),
                    2
                );
                assert!(!implicit_cfg.inbounds[0].node.has_tcp_congestion());
                assert!(!implicit_cfg.outbounds[0].has_tcp_congestion());
                assert_eq!(
                    implicit_cfg.inbounds[0].node.option("transport").unwrap()["config"]["tcp-congestion"],
                    serde_json::json!({ "algorithm": "system" })
                );
                assert_eq!(
                    implicit_cfg.outbounds[0].option("transport").unwrap()["config"]["tcp-congestion"],
                    serde_json::json!({ "algorithm": "system" })
                );
                assert_eq!(
                    implicit_cfg.outbounds[0].option("transport"),
                    explicit_cfg.outbounds[0].option("transport")
                );
            }
        }

        // 2. On Windows with `tcp-cc-win.sys`, DirTLS outbound keeps BBR while DirTLS inbound
        // degrades to `system` identically for implicit and explicit default BBR.
        let mut win_imp = build_dirtls("", "");
        let mut win_exp = build_dirtls("", explicit_default_cc);
        let w_win_imp = apply_unprivileged_policy(&mut win_imp, &win_admin).unwrap();
        let w_win_exp = apply_unprivileged_policy(&mut win_exp, &win_admin).unwrap();
        assert_eq!(w_win_imp, w_win_exp);
        assert!(!win_imp.inbounds[0].node.has_tcp_congestion());
        assert!(win_imp.outbounds[0].has_tcp_congestion());
        assert!(win_exp.outbounds[0].has_tcp_congestion());

        // 3. Explicit `tcp-cc: error` rejects both implicit and explicit default DirTLS BBR.
        for caps in [&unsupported, &win_user, &win_admin] {
            let err_imp = apply_unprivileged_policy(
                &mut build_dirtls("config: { on-unprivileged: { tcp-cc: error } }", ""),
                caps,
            )
            .unwrap_err()
            .to_string();
            let err_exp = apply_unprivileged_policy(
                &mut build_dirtls(
                    "config: { on-unprivileged: { tcp-cc: error } }",
                    explicit_default_cc,
                ),
                caps,
            )
            .unwrap_err()
            .to_string();
            assert_eq!(err_imp, err_exp);
            assert!(err_imp.contains("configures tcp-congestion"), "{err_imp}");
        }

        // 4. Non-default `tcp-congestion` on DirTLS still errors under default `on-unprivileged`.
        let non_default_cc = "tcp-congestion: { algorithm: bbr, bbr-profile: aggressive }";
        assert!(
            apply_unprivileged_policy(&mut build_dirtls("", non_default_cc), &win_user).is_err()
        );
    }

    #[cfg(feature = "tsubasa")]
    #[test]
    fn tsubasa_faketcp_and_auto_privilege_handling() {
        let auto_yaml = r#"
inbounds:
  - name: tsu-in
    type: tsubasa
    listen: 127.0.0.1:18443
    password: example-test-password-1
    transport: auto
outbounds:
  - name: tsu-out
    type: tsubasa
    server: 127.0.0.1
    port: 18443
    password: example-test-password-1
    transport: auto
route: ['MATCH,tsu-out']
"#;
        let mut unpriv_linux = Capabilities::unprivileged(false);
        unpriv_linux.linux_ftcp_tun = true;
        let mut cfg = parse_cfg(auto_yaml);
        let warns = apply_unprivileged_policy(&mut cfg, &unpriv_linux).unwrap();
        assert_eq!(
            cfg.inbounds[0].node.tsubasa_transport().unwrap(),
            Some("udp")
        );
        assert_eq!(cfg.outbounds[0].tsubasa_transport().unwrap(), Some("udp"));
        assert_eq!(warns.len(), 2);

        let faketcp_yaml = r#"
inbounds:
  - name: socks
    type: socks5
    listen: 127.0.0.1:11080
outbounds:
  - name: tsu-ftcp
    type: tsubasa
    server: 198.51.100.10
    port: 443
    password: example-test-password-2
    transport: faketcp
route: ['MATCH,tsu-ftcp']
"#;
        let win_unpriv = Capabilities::from_windows_elevation(false, false);
        assert!(apply_unprivileged_policy(&mut parse_cfg(faketcp_yaml), &win_unpriv).is_err());

        let fallback_yaml =
            format!("config: {{ on-unprivileged: {{ adtp-ftcp: fallback-udp }} }}\n{faketcp_yaml}");
        let mut degraded = parse_cfg(&fallback_yaml);
        let warns = apply_unprivileged_policy(&mut degraded, &win_unpriv).unwrap();
        assert_eq!(
            degraded.outbounds[0].tsubasa_transport().unwrap(),
            Some("udp")
        );
        assert_eq!(warns[0].code, "priv.tsubasa_faketcp.fallback_udp");

        // Windows inbound `transport: faketcp` MUST fail rather than falling back to UDP.
        let win_inbound_yaml = r#"
config: { on-unprivileged: { adtp-ftcp: fallback-udp } }
inbounds:
  - name: tsu-win-in
    type: tsubasa
    listen: 0.0.0.0:18443
    password: example-test-password-3
    transport: faketcp
outbounds:
  - name: direct
    type: direct
route: ['MATCH,direct']
"#;
        let win_admin = Capabilities::from_windows_elevation(true, false);
        let err =
            apply_unprivileged_policy(&mut parse_cfg(win_inbound_yaml), &win_admin).unwrap_err();
        assert!(err.to_string().contains("only supported on Linux"), "{err}");
    }

    #[cfg(feature = "tsubasa")]
    #[test]
    fn tsubasa_udp_fallback_rewrites_look_tls_to_quic_and_warns() {
        let mut unpriv_linux = Capabilities::unprivileged(false);
        unpriv_linux.linux_ftcp_tun = true;

        // 1. Inbound `transport: auto` + `look: tls` degrades to `transport: udp` + `look: quic`.
        let auto_tls_yaml = r#"
inbounds:
  - name: tsu-auto-tls
    type: tsubasa
    listen: 127.0.0.1:18443
    password: example-test-password-1
    transport: auto
    look: tls
outbounds:
  - name: direct
    type: direct
route: ['MATCH,direct']
"#;
        let mut cfg_auto = parse_cfg(auto_tls_yaml);
        let warns_auto = apply_unprivileged_policy(&mut cfg_auto, &unpriv_linux).unwrap();
        assert_eq!(
            cfg_auto.inbounds[0].node.tsubasa_transport().unwrap(),
            Some("udp")
        );
        assert_eq!(cfg_auto.inbounds[0].node.tsubasa_look(), Some("quic"));
        assert!(
            warns_auto[0]
                .message
                .contains("changed look from 'tls' to 'quic'"),
            "{:?}",
            warns_auto
        );

        // 2. Inbound & Outbound `transport: faketcp` + `look: tls` under `fallback-udp`.
        let fb_tls_yaml = r#"
config: { on-unprivileged: { adtp-ftcp: fallback-udp } }
inbounds:
  - name: tsu-ftcp-in
    type: tsubasa
    listen: 127.0.0.1:18444
    password: example-test-password-2
    transport: faketcp
    look: tls
outbounds:
  - name: tsu-ftcp-out
    type: tsubasa
    server: 198.51.100.10
    port: 18444
    password: example-test-password-2
    transport: faketcp
    look: tls
route: ['MATCH,tsu-ftcp-out']
"#;
        let mut cfg_fb = parse_cfg(fb_tls_yaml);
        let warns_fb = apply_unprivileged_policy(&mut cfg_fb, &unpriv_linux).unwrap();
        assert_eq!(
            cfg_fb.inbounds[0].node.tsubasa_transport().unwrap(),
            Some("udp")
        );
        assert_eq!(cfg_fb.inbounds[0].node.tsubasa_look(), Some("quic"));
        assert_eq!(
            cfg_fb.outbounds[0].tsubasa_transport().unwrap(),
            Some("udp")
        );
        assert_eq!(cfg_fb.outbounds[0].tsubasa_look(), Some("quic"));
        assert_eq!(warns_fb.len(), 2);
        assert!(
            warns_fb
                .iter()
                .all(|w| w.message.contains("changed look from 'tls' to 'quic'")),
            "{:?}",
            warns_fb
        );
        assert_eq!(cfg_fb.outbounds[0].tsubasa_look(), Some("quic"));

        // 3. Explicit invalid `transport: udp` + `look: tls` is rejected at `Config::validate()`.
        let bad_yaml = r#"
inbounds:
  - name: socks
    type: socks5
    listen: 127.0.0.1:11080
outbounds:
  - name: bad-tsu
    type: tsubasa
    server: 198.51.100.10
    port: 443
    password: example-test-password-3
    transport: udp
    look: tls
route: ['MATCH,bad-tsu']
"#;
        assert!(Config::parse(Path::new("/etc/calibox/bad.yaml"), bad_yaml).is_err());
    }

    #[cfg(feature = "tsubasa")]
    #[test]
    fn windows_windivert_probe_predicate_includes_auto_and_faketcp() {
        let make = |transport: &str| {
            parse_cfg(&format!(
                r#"
inbounds:
  - name: socks
    type: socks5
    listen: 127.0.0.1:11080
outbounds:
  - name: tsu
    type: tsubasa
    server: 198.51.100.10
    port: 443
    password: example-test-password
    transport: {transport}
route: ['MATCH,tsu']
"#
            ))
        };
        assert!(!wants_tsubasa_windivert_probe(&make("udp")));
        assert!(wants_tsubasa_windivert_probe(&make("faketcp")));
        assert!(wants_tsubasa_windivert_probe(&make("auto")));
    }

    #[test]
    fn adtp_ftcp_tls_fallback_udp_strips_fields_and_warns_about_disguise_loss() {
        let psk = "11".repeat(32);
        let yaml = format!(
            r#"
config:
  on-unprivileged:
    adtp-ftcp: fallback-udp
inbounds:
  - name: socks
    type: socks5
    listen: 127.0.0.1:11080
  - name: ftcp-tls-in
    type: vless
    listen: 0.0.0.0:18443
    users: [{{ uuid: 11111111-1111-1111-1111-111111111111 }}]
    transport:
      type: adtp-ftcp-tls
      config:
        target: www.example.com:443
        cipher: auto
        psks: ['{psk}']
outbounds:
  - name: ftcp-tls-out
    type: vless
    server: 198.51.100.20
    port: 18443
    uuid: 11111111-1111-1111-1111-111111111111
    transport:
      type: adtp-ftcp-tls
      config:
        sni: www.example.com
        cipher: auto
        psk: '{psk}'
route: ['MATCH,ftcp-tls-out']
"#
        );

        // 1. Completely unprivileged: both inbound and outbound degrade cleanly to `adtp-udp`,
        //    strip `sni` and `target` so ADTP deserialization does not fail at startup,
        //    and warn explicitly that the TLS 1.3 wire disguise is lost.
        let mut cfg_unpriv = parse_cfg(&yaml);
        let warns =
            apply_unprivileged_policy(&mut cfg_unpriv, &Capabilities::unprivileged(false)).unwrap();
        assert_eq!(warns.len(), 2, "{warns:?}");
        let ib = &cfg_unpriv.inbounds[1].node;
        let ob = &cfg_unpriv.outbounds[0];
        assert_eq!(ib.transport_type(), Some("adtp-udp"));
        assert_eq!(ob.transport_type(), Some("adtp-udp"));
        assert!(!ib.is_adtp_ftcp_tls());
        assert!(!ob.is_adtp_ftcp_tls());
        for key in ["sni", "target", "ftcp-mode"] {
            assert!(
                ib.option("transport")
                    .and_then(|t| t.get("config"))
                    .and_then(|c| c.get(key))
                    .is_none(),
                "{key}"
            );
            assert!(
                ob.option("transport")
                    .and_then(|t| t.get("config"))
                    .and_then(|c| c.get(key))
                    .is_none(),
                "{key}"
            );
        }
        calibox_inbound::Listener::new(&cfg_unpriv.inbounds[1]).unwrap();
        calibox_outbound::build(&cfg_unpriv.outbounds[0]).unwrap();
        assert!(
            warns.iter().any(|w| w.target == "outbound:ftcp-tls-out"
                && w.feature == "adtp-ftcp"
                && w.message.contains("TLS 1.3 wire disguise stripped")),
            "{warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.target == "inbound:ftcp-tls-in"
                && w.feature == "adtp-ftcp"
                && w.message
                    .contains("TLS 1.3 wire disguise and 'target' fallback stripped")),
            "{warns:?}"
        );

        // 2. Host with `CAP_NET_ADMIN` + `/dev/net/tun` (`tun` available) but missing `CAP_NET_RAW`:
        //    outbound `adtp-ftcp-tls` stays `adtp-ftcp-tls` (`tun`), while inbound `adtp-ftcp-tls`
        //    (which supports ONLY Linux `raw`) degrades to `adtp-udp` instead of settling to `tun`.
        let mut tun_only = Capabilities::unprivileged(false);
        tun_only.linux_ftcp_tun = true;
        tun_only.tun_device = true;
        tun_only.net_admin = true;
        let mut cfg_tun = parse_cfg(&yaml);
        let warns_tun = apply_unprivileged_policy(&mut cfg_tun, &tun_only).unwrap();
        assert_eq!(cfg_tun.inbounds[1].node.transport_type(), Some("adtp-udp"));
        assert_eq!(cfg_tun.outbounds[0].transport_type(), Some("adtp-ftcp-tls"));
        assert!(cfg_tun.outbounds[0].is_adtp_ftcp_tls());
        assert_eq!(warns_tun.len(), 1, "{warns_tun:?}");
        assert_eq!(warns_tun[0].target, "inbound:ftcp-tls-in");

        // 3. `http-target` on `adtp-ftcp-tls` inbound is also stripped on both `fallback-udp` and
        //    `fallback-tcp` without opening `cert-file` or starting any cover listener.
        for action in ["fallback-udp", "fallback-tcp"] {
            let http_yaml = format!(
                r#"
config:
  on-unprivileged:
    adtp-ftcp: {action}
inbounds:
  - name: local-socks
    type: socks5
    listen: 127.0.0.1:11080
  - name: ftcp-tls-own
    type: vless
    listen: 127.0.0.1:0
    decryption: none
    users: [{{ uuid: 11111111-1111-1111-1111-111111111111 }}]
    transport:
      type: adtp-ftcp-tls
      config:
        cipher: auto
        psks: ['{psk}']
        http-target:
          dest: 127.0.0.1:8080
          cert-file: /nonexistent/cover.crt
          key-file: /nonexistent/cover.key
outbounds:
  - name: direct-out
    type: direct
route: ['MATCH,direct-out']
"#
            );
            let mut cfg_http = calibox_config::Config::parse_unvalidated(
                std::path::Path::new("priv_http_target.yaml"),
                &http_yaml,
            )
            .unwrap();
            // Assign a valid high port so `validate` and `Listener::new` succeed.
            cfg_http.inbounds[1].listen.set_port(28443);
            cfg_http.validate().unwrap();
            let warns_http =
                apply_unprivileged_policy(&mut cfg_http, &Capabilities::unprivileged(false))
                    .unwrap();
            if action == "fallback-udp" {
                let ib_http = &cfg_http.inbounds[1].node;
                assert_eq!(ib_http.transport_type(), Some("adtp-udp"));
                assert!(
                    ib_http
                        .option("transport")
                        .and_then(|t| t.get("config"))
                        .and_then(|c| c.get("http-target"))
                        .is_none()
                );
                assert!(
                    warns_http
                        .iter()
                        .any(|w| w.message.contains("'http-target' fallback stripped")),
                    "{warns_http:?}"
                );
                // If `http-target` had not been stripped, `Listener::new` would fail trying to open `/nonexistent/cover.crt`.
                calibox_inbound::Listener::new(&cfg_http.inbounds[1]).unwrap();
            } else {
                // Plain VLESS (`encryption: none`) blocks `fallback-tcp` to avoid plaintext downgrade;
                // test encrypted Shadowsocks over `adtp-ftcp-tls` for `fallback-tcp`.
                let ss_yaml = format!(
                    r#"
config:
  on-unprivileged:
    adtp-ftcp: fallback-tcp
inbounds:
  - name: ss-own
    type: ss2022
    listen: 127.0.0.1:28444
    cipher: 2022-blake3-aes-128-gcm
    password: 'MTExMTExMTExMTExMTExMQ=='
    transport:
      type: adtp-ftcp-tls
      config:
        cipher: auto
        psks: ['{psk}']
        http-target:
          dest: 127.0.0.1:8080
          cert-file: /nonexistent/cover.crt
          key-file: /nonexistent/cover.key
route: ['MATCH,DIRECT']
"#
                );
                let mut cfg_ss = parse_cfg(&ss_yaml);
                let warns_ss =
                    apply_unprivileged_policy(&mut cfg_ss, &Capabilities::unprivileged(false))
                        .unwrap();
                assert_eq!(cfg_ss.inbounds[0].node.transport_type(), Some("tcp"));
                assert!(
                    cfg_ss.inbounds[0]
                        .node
                        .option("transport")
                        .and_then(|t| t.get("config"))
                        .is_none()
                );
                assert!(
                    warns_ss
                        .iter()
                        .any(|w| w.message.contains("'http-target' fallback stripped")),
                    "{warns_ss:?}"
                );
                calibox_inbound::Listener::new(&cfg_ss.inbounds[0]).unwrap();
            }
        }
    }

    #[test]
    fn unix_non_linux_caps_reject_or_degrade_unsupported_features() {
        let caps = Capabilities::from_unix_euid(1000, true, false);

        // tproxy errors by default and skips under on-unprivileged.
        let tproxy_yaml = r#"
inbounds:
  - name: local-socks
    type: socks5
    listen: 127.0.0.1:11080
  - name: tp-in
    type: tproxy
    listen: 127.0.0.1:17899
route: ['MATCH,DIRECT']
"#;
        let err = apply_unprivileged_policy(&mut parse_cfg(tproxy_yaml), &caps)
            .unwrap_err()
            .to_string();
        assert!(err.contains("tproxy"), "{err}");

        let mut tp_skip = parse_cfg(&format!(
            "config: {{ on-unprivileged: {{ tproxy: skip }} }}\n{tproxy_yaml}"
        ));
        let warns = apply_unprivileged_policy(&mut tp_skip, &caps).unwrap();
        assert_eq!(tp_skip.inbounds.len(), 1);
        assert!(warns.iter().any(|w| w.code == "priv.tproxy.skip"));

        // adtp-ftcp errors by default and degrades to adtp-udp.
        let psk = "1111111111111111111111111111111111111111111=";
        let ftcp_yaml = format!(
            r#"
inbounds:
  - name: local-socks
    type: socks5
    listen: 127.0.0.1:11080
outbounds:
  - name: ftcp-out
    type: vless
    server: 198.51.100.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    transport:
      type: adtp-ftcp
      config:
        cipher: auto
        psks: ['{psk}']
route: ['MATCH,ftcp-out']
"#
        );
        let err = apply_unprivileged_policy(&mut parse_cfg(&ftcp_yaml), &caps)
            .unwrap_err()
            .to_string();
        assert!(err.contains("only supported on Linux"), "{err}");

        let mut ftcp_fb = parse_cfg(&format!(
            "config: {{ on-unprivileged: {{ adtp-ftcp: fallback-udp }} }}\n{ftcp_yaml}"
        ));
        let warns = apply_unprivileged_policy(&mut ftcp_fb, &caps).unwrap();
        assert_eq!(ftcp_fb.outbounds[0].transport_type(), Some("adtp-udp"));
        assert!(
            warns
                .iter()
                .any(|w| w.code == "priv.adtp_ftcp.fallback_udp")
        );

        // Explicit tcp-congestion errors under tcp-cc: error and clears under kernel-default.
        let cc_yaml = r#"
config:
  on-unprivileged:
    tcp-cc: error
inbounds:
  - name: local-socks
    type: socks5
    listen: 127.0.0.1:11080
outbounds:
  - name: ss-cc
    type: ss
    server: 198.51.100.1
    port: 8388
    cipher: aes-128-gcm
    password: secret
    tcp-congestion:
      algorithm: bbr
route: ['MATCH,ss-cc']
"#;
        let err = apply_unprivileged_policy(&mut parse_cfg(cc_yaml), &caps)
            .unwrap_err()
            .to_string();
        assert!(err.contains("tcp-congestion"), "{err}");

        let mut cc_fb = parse_cfg(&cc_yaml.replace("tcp-cc: error", "tcp-cc: kernel-default"));
        let warns = apply_unprivileged_policy(&mut cc_fb, &caps).unwrap();
        assert!(!cc_fb.outbounds[0].has_tcp_congestion());
        assert!(warns.iter().any(|w| w.code == "priv.tcp_cc.kernel_default"));

        // tsubasa auto pins to udp (rewriting look: tls -> quic), faketcp errors/degrades.
        #[cfg(feature = "tsubasa")]
        {
            let ts_key = "1111111111111111111111111111111111111111111=";
            let ts_out_auto = format!(
                r#"
inbounds:
  - name: local-socks
    type: socks5
    listen: 127.0.0.1:11080
outbounds:
  - name: ts-auto
    type: tsubasa
    server: 198.51.100.1
    port: 443
    psk: '{ts_key}'
    transport: auto
route: ['MATCH,ts-auto']
"#
            );
            let mut cfg_auto = parse_cfg(&ts_out_auto);
            let warns = apply_unprivileged_policy(&mut cfg_auto, &caps).unwrap();
            assert_eq!(
                cfg_auto.outbounds[0].tsubasa_transport().unwrap(),
                Some("udp")
            );
            assert!(
                warns
                    .iter()
                    .any(|w| w.code == "priv.tsubasa_faketcp.auto_udp")
            );

            let ts_out_ftcp = format!(
                r#"
inbounds:
  - name: local-socks
    type: socks5
    listen: 127.0.0.1:11080
outbounds:
  - name: ts-ftcp
    type: tsubasa
    server: 198.51.100.1
    port: 443
    psk: '{ts_key}'
    transport: faketcp
    look: tls
route: ['MATCH,ts-ftcp']
"#
            );
            let err = apply_unprivileged_policy(&mut parse_cfg(&ts_out_ftcp), &caps)
                .unwrap_err()
                .to_string();
            assert!(err.contains("only supported on Linux"), "{err}");

            let mut cfg_fb = parse_cfg(&format!(
                "config: {{ on-unprivileged: {{ adtp-ftcp: fallback-udp }} }}\n{ts_out_ftcp}"
            ));
            let warns = apply_unprivileged_policy(&mut cfg_fb, &caps).unwrap();
            assert_eq!(
                cfg_fb.outbounds[0].tsubasa_transport().unwrap(),
                Some("udp")
            );
            assert_eq!(cfg_fb.outbounds[0].tsubasa_look(), Some("quic"));
            assert!(
                warns
                    .iter()
                    .any(|w| w.code == "priv.tsubasa_faketcp.fallback_udp")
            );

            for transport in ["faketcp", "auto"] {
                let ts_in = format!(
                    r#"
inbounds:
  - name: ts-in
    type: tsubasa
    listen: 127.0.0.1:28445
    psk: '{ts_key}'
    transport: {transport}
route: ['MATCH,DIRECT']
"#
                );
                let err = apply_unprivileged_policy(&mut parse_cfg(&ts_in), &caps)
                    .unwrap_err()
                    .to_string();
                assert!(
                    err.contains("only supported on Linux"),
                    "{transport}: {err}"
                );
            }
        }
    }
}
