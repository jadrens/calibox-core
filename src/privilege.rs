//! Central resolver applying `config.on-unprivileged` against detected process capabilities.

use anyhow::{Result, bail};
use calibox_config::{
    AdtpFtcpAction, AdtpFtcpPolicy, Config, IcmpPrivilegePolicy, PortConflictPolicy,
    PrivilegedPortPolicy, SocketBindPrivilegePolicy, TproxyPrivilegePolicy, TunPrivilegePolicy,
};
use calibox_transport::privilege::{Capabilities, RuntimeWarning};
use calibox_tun::ForwardIcmp;
use std::collections::HashSet;

fn remap_privileged_port(
    orig: u16,
    policy: &PrivilegedPortPolicy,
) -> Result<Option<u16>> {
    match policy {
        PrivilegedPortPolicy::Error | PrivilegedPortPolicy::Skip => Ok(None),
        PrivilegedPortPolicy::Remap {
            overrides, formula, ..
        } => {
            if let Some(&mapped) = overrides.get(&orig) {
                return Ok(Some(mapped));
            }
            if let Some(f) = formula {
                return f.eval_unprivileged(orig).map(Some).map_err(|e| anyhow::anyhow!("{e}"));
            }
            bail!(
                "privileged port {orig} has no matching override or formula in config.on-unprivileged.privileged-port"
            );
        }
    }
}

fn adtp_required_caps(transport: &str) -> &'static [&'static str] {
    match transport {
        "adtp-ftcp-mimic" => &["CAP_BPF", "CAP_NET_ADMIN"],
        "adtp-ftcp-tun" => &["CAP_NET_ADMIN", "/dev/net/tun"],
        _ => &[],
    }
}

fn adtp_policy_for<'a>(
    transport: &str,
    mimic: &'a AdtpFtcpPolicy,
    tun: &'a AdtpFtcpPolicy,
) -> Option<&'a AdtpFtcpPolicy> {
    match transport {
        "adtp-ftcp-mimic" => Some(mimic),
        "adtp-ftcp-tun" => Some(tun),
        _ => None,
    }
}

fn can_run_adtp_transport(transport: &str, caps: &Capabilities) -> bool {
    match transport {
        "adtp-ftcp-mimic" => caps.can_adtp_ftcp_mimic(),
        "adtp-ftcp-tun" => caps.can_adtp_ftcp_tun(),
        _ => true,
    }
}

fn has_host_managed_tun_routing(opts: &calibox_tun::Config) -> bool {
    opts.auto_route
        || opts.auto_redirect
        || opts.strict_route
        || opts.auto_route_lan
        || !opts.route_exclude_address.is_empty()
        || !opts.exclude_interface.is_empty()
        || !opts.exclude_uid.is_empty()
        || !opts.exclude_uid_range.is_empty()
}

fn clear_host_managed_tun_routing(opts: &mut calibox_tun::Config) {
    opts.auto_route = false;
    opts.auto_redirect = false;
    opts.strict_route = false;
    opts.auto_route_lan = false;
    opts.route_exclude_address.clear();
    opts.exclude_interface.clear();
    opts.exclude_uid.clear();
    opts.exclude_uid_range.clear();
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

    // 1. TPROXY inbounds require CAP_NET_ADMIN.
    if !caps.net_admin {
        let mut kept = Vec::with_capacity(cfg.inbounds.len());
        for inbound in cfg.inbounds.drain(..) {
            if inbound.node.kind == "tproxy" {
                match policy.tproxy {
                    TproxyPrivilegePolicy::Error => {
                        bail!(
                            "inbound '{}' uses type 'tproxy' which requires CAP_NET_ADMIN; run with privilege or set config.on-unprivileged.tproxy: skip",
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
                            ["CAP_NET_ADMIN"],
                            "skip",
                            Some(listen),
                            None,
                            format!(
                                "inbound '{name}' (tproxy) skipped because CAP_NET_ADMIN is unavailable"
                            ),
                        ));
                        continue;
                    }
                }
            }
            kept.push(inbound);
        }
        cfg.inbounds = kept;
    }

    // 2. ADTP Fake-TCP carriers (`adtp-ftcp-mimic` / `adtp-ftcp-tun`) on outbounds and inbounds.
    for node in &mut cfg.outbounds {
        let Some(transport) = node.adtp_transport_type().map(str::to_owned) else {
            continue;
        };
        if can_run_adtp_transport(&transport, caps) {
            continue;
        }
        let Some(adtp_policy) =
            adtp_policy_for(&transport, &policy.adtp_ftcp_mimic, &policy.adtp_ftcp_tun)
        else {
            continue;
        };
        let req_caps = adtp_required_caps(&transport);
        match adtp_policy.action {
            AdtpFtcpAction::Error => {
                bail!(
                    "outbound '{}' uses '{}' which requires {:?} (Linux kernel support); run with privilege or set config.on-unprivileged.{}: fallback-udp | fallback-tcp | disable",
                    node.name,
                    transport,
                    req_caps,
                    transport
                );
            }
            AdtpFtcpAction::FallbackUdp => {
                mutated = true;
                let mut port_note = String::new();
                let mut from_desc = transport.clone();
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
                        node.set_server_port(new_port);
                        from_desc = format!("{transport} (port {old_port})");
                        to_desc = format!("adtp-udp (port {new_port})");
                        port_note = format!(" and remapped port {old_port} -> {new_port}");
                    }
                }
                node.set_transport_adtp_udp();
                warnings.push(RuntimeWarning::privilege(
                    "priv.adtp_ftcp.fallback_udp",
                    transport.clone(),
                    format!("outbound:{}", node.name),
                    req_caps.iter().copied(),
                    "fallback-udp",
                    Some(from_desc),
                    Some(to_desc),
                    format!(
                        "outbound '{}' degraded from '{transport}' to 'adtp-udp'{port_note} (wire fingerprint changed; server must accept adtp-udp)",
                        node.name
                    ),
                ));
            }
            AdtpFtcpAction::FallbackTcp => {
                mutated = true;
                let mut port_note = String::new();
                let mut from_desc = transport.clone();
                let mut to_desc = "tcp".to_owned();
                if let Some(formula) = &adtp_policy.port {
                    let base_port = node
                        .server_port()
                        .or_else(|| node.adtp_server_addr().map(|a| a.port()));
                    if let Some(old_port) = base_port {
                        let new_port = formula
                            .eval_port(old_port)
                            .map_err(|e| anyhow::anyhow!("outbound '{}' {e}", node.name))?;
                        node.set_server_port(new_port);
                        from_desc = format!("{transport} (port {old_port})");
                        to_desc = format!("tcp (port {new_port})");
                        port_note = format!(" and remapped port {old_port} -> {new_port}");
                    }
                }
                node.set_transport_tcp();
                warnings.push(RuntimeWarning::privilege(
                    "priv.adtp_ftcp.fallback_tcp",
                    transport.clone(),
                    format!("outbound:{}", node.name),
                    req_caps.iter().copied(),
                    "fallback-tcp",
                    Some(from_desc),
                    Some(to_desc),
                    format!(
                        "outbound '{}' degraded from '{transport}' to plain 'tcp'{port_note} (ADTP disabled; server must accept TCP)",
                        node.name
                    ),
                ));
            }
            AdtpFtcpAction::Disable => {
                mutated = true;
                let reason = format!(
                    "'{transport}' requires {:?} which is unavailable in this process",
                    req_caps
                );
                node.mark_disabled(reason.clone());
                warnings.push(RuntimeWarning::privilege(
                    "priv.adtp_ftcp.disable",
                    transport.clone(),
                    format!("outbound:{}", node.name),
                    req_caps.iter().copied(),
                    "disable",
                    Some(transport),
                    Some("disabled".to_owned()),
                    format!("outbound '{}' disabled: {reason}", node.name),
                ));
            }
        }
    }

    let mut kept_inbounds = Vec::with_capacity(cfg.inbounds.len());
    for mut inbound in cfg.inbounds.drain(..) {
        let Some(transport) = inbound.node.adtp_transport_type().map(str::to_owned) else {
            kept_inbounds.push(inbound);
            continue;
        };
        if can_run_adtp_transport(&transport, caps) {
            kept_inbounds.push(inbound);
            continue;
        }
        let Some(adtp_policy) =
            adtp_policy_for(&transport, &policy.adtp_ftcp_mimic, &policy.adtp_ftcp_tun)
        else {
            kept_inbounds.push(inbound);
            continue;
        };
        let req_caps = adtp_required_caps(&transport);
        match adtp_policy.action {
            AdtpFtcpAction::Error => {
                bail!(
                    "inbound '{}' uses '{}' which requires {:?} (Linux kernel support); run with privilege or set config.on-unprivileged.{}: fallback-udp | fallback-tcp | disable",
                    inbound.node.name,
                    transport,
                    req_caps,
                    transport
                );
            }
            AdtpFtcpAction::FallbackUdp => {
                mutated = true;
                let old_addr = inbound.listen;
                if let Some(formula) = &adtp_policy.port {
                    let new_port = formula
                        .eval_port(inbound.listen.port())
                        .map_err(|e| anyhow::anyhow!("inbound '{}' {e}", inbound.node.name))?;
                    inbound.listen.set_port(new_port);
                }
                inbound.node.set_transport_adtp_udp();
                warnings.push(RuntimeWarning::privilege(
                    "priv.adtp_ftcp.fallback_udp",
                    transport.clone(),
                    format!("inbound:{}", inbound.node.name),
                    req_caps.iter().copied(),
                    "fallback-udp",
                    Some(format!("{transport} ({old_addr})")),
                    Some(format!("adtp-udp ({})", inbound.listen)),
                    format!(
                        "inbound '{}' degraded from '{transport}' on {old_addr} to 'adtp-udp' on {}",
                        inbound.node.name, inbound.listen
                    ),
                ));
                kept_inbounds.push(inbound);
            }
            AdtpFtcpAction::FallbackTcp => {
                mutated = true;
                let old_addr = inbound.listen;
                if let Some(formula) = &adtp_policy.port {
                    let new_port = formula
                        .eval_port(inbound.listen.port())
                        .map_err(|e| anyhow::anyhow!("inbound '{}' {e}", inbound.node.name))?;
                    inbound.listen.set_port(new_port);
                }
                inbound.node.set_transport_tcp();
                warnings.push(RuntimeWarning::privilege(
                    "priv.adtp_ftcp.fallback_tcp",
                    transport.clone(),
                    format!("inbound:{}", inbound.node.name),
                    req_caps.iter().copied(),
                    "fallback-tcp",
                    Some(format!("{transport} ({old_addr})")),
                    Some(format!("tcp ({})", inbound.listen)),
                    format!(
                        "inbound '{}' degraded from '{transport}' on {old_addr} to plain 'tcp' on {}",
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
                    transport.clone(),
                    format!("inbound:{name}"),
                    req_caps.iter().copied(),
                    "disable",
                    Some(format!("{transport} ({})", inbound.listen)),
                    Some("disabled".to_owned()),
                    format!("inbound '{name}' ({transport}) skipped because {:?} is unavailable", req_caps),
                ));
            }
        }
    }
    cfg.inbounds = kept_inbounds;

    // 3. Privileged listen ports (< 1024) require CAP_NET_BIND_SERVICE.
    if !caps.net_bind_service {
        let on_conflict = match &policy.privileged_port {
            PrivilegedPortPolicy::Remap { on_conflict, .. } => *on_conflict,
            _ => PortConflictPolicy::Error,
        };
        let mut occupied_ports: HashSet<u16> = HashSet::new();
        if cfg.api.enable && cfg.api.listen.port() >= 1024 {
            occupied_ports.insert(cfg.api.listen.port());
        }
        if cfg.dns.enable && cfg.dns.listen.port() >= 1024 {
            occupied_ports.insert(cfg.dns.listen.port());
        }
        for ib in &cfg.inbounds {
            if ib.listen.port() >= 1024 {
                occupied_ports.insert(ib.listen.port());
            }
        }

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
                    if !occupied_ports.insert(mapped) {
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
                    if !occupied_ports.insert(mapped) {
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
                    if !occupied_ports.insert(mapped) {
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
                        ib.listen.set_port(mapped);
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

    // 5. Socket binding (`interface-name` -> SO_BINDTODEVICE, `routing-mark` -> SO_MARK).
    for (scope, node) in cfg
        .inbounds
        .iter_mut()
        .map(|i| ("inbound", &mut i.node))
        .chain(cfg.outbounds.iter_mut().map(|o| ("outbound", o)))
    {
        if let Some(iface) = node.interface_name.clone()
            && !caps.net_raw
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
            && !caps.net_admin
        {
            match policy.socket_bind {
                SocketBindPrivilegePolicy::Error => {
                    bail!(
                        "{scope} '{}' sets routing-mark {mark} (SO_MARK) which requires CAP_NET_ADMIN; set config.on-unprivileged.socket-bind: ignore",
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
                        ["CAP_NET_ADMIN"],
                        "ignore",
                        Some(format!("routing-mark={mark}")),
                        None,
                        format!(
                            "{scope} '{}' ignored routing-mark {mark} because CAP_NET_ADMIN is unavailable",
                            node.name
                        ),
                    ));
                }
            }
        }
    }
    if let Some(tun) = &mut cfg.proxy.tun
        && tun.options.routing_mark != 0
        && (tun.options.auto_route || tun.options.auto_redirect)
        && !caps.net_admin
    {
        match policy.socket_bind {
            SocketBindPrivilegePolicy::Error => {
                bail!(
                    "proxy.tun routing-mark {} requires CAP_NET_ADMIN; set config.on-unprivileged.socket-bind: ignore",
                    tun.options.routing_mark
                );
            }
            SocketBindPrivilegePolicy::Ignore => {
                mutated = true;
                let old = tun.options.routing_mark;
                tun.options.routing_mark = 0;
                warnings.push(RuntimeWarning::privilege(
                    "priv.socket_bind.ignore_mark",
                    "socket-bind",
                    "proxy.tun",
                    ["CAP_NET_ADMIN"],
                    "ignore",
                    Some(format!("routing-mark={old}")),
                    Some("0".to_owned()),
                    format!(
                        "proxy.tun ignored routing-mark {old} because CAP_NET_ADMIN is unavailable"
                    ),
                ));
            }
        }
    }

    // 6. ICMP forwarding (`forward-icmp`).
    if let Some(tun) = &mut cfg.proxy.tun {
        let missing: Option<(String, Vec<&'static str>)> = match &tun.options.forward_icmp {
            ForwardIcmp::Direct | ForwardIcmp::Proxy if !caps.can_icmp_direct() => {
                Some((tun.options.forward_icmp.as_str().to_owned(), vec!["CAP_NET_RAW"]))
            }
            ForwardIcmp::Device(_) if !caps.net_raw => {
                Some((tun.options.forward_icmp.as_str().to_owned(), vec!["CAP_NET_RAW"]))
            }
            _ => None,
        };
        if let Some((orig_mode, req_caps)) = missing {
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

    if mutated {
        if cfg.inbounds.is_empty() {
            bail!(
                "all inbounds were removed by config.on-unprivileged degradation; no listener remains"
            );
        }
        cfg.validate()?;
    }

    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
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
      type: adtp-ftcp-mimic
route: ['MATCH,node-mimic']
"#,
        );
        let err = apply_unprivileged_policy(&mut cfg, &Capabilities::unprivileged(false))
            .unwrap_err()
            .to_string();
        assert!(err.contains("adtp-ftcp-mimic"));
        assert!(err.contains("on-unprivileged"));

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
    adtp-ftcp-mimic:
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
      type: adtp-ftcp-mimic
      config:
        ebpf-iface: eth0
        ebpf-object: built-in
route: ['MATCH,node-mimic']
"#,
        );
        let warns =
            apply_unprivileged_policy(&mut cfg_udp, &Capabilities::unprivileged(false)).unwrap();
        assert_eq!(warns.len(), 1);
        assert_eq!(warns[0].action, "fallback-udp");
        assert_eq!(cfg_udp.outbounds[0].adtp_transport_type(), Some("adtp-udp"));
        assert_eq!(cfg_udp.outbounds[0].server_port(), Some(1443));

        let mut cfg_tcp = parse_cfg(
            r#"
config:
  on-unprivileged:
    adtp-ftcp-tun:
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
      type: adtp-ftcp-tun
      config:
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
      type: adtp-ftcp-mimic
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
    enable-auto-route: true
    forward-icmp: direct
route: ['MATCH,direct-mark']
"#,
        );
        let warns = apply_unprivileged_policy(&mut cfg, &Capabilities::unprivileged(false)).unwrap();
        assert_eq!(cfg.api.listen.port(), 1080);
        assert_eq!(cfg.dns.listen.port(), 1053);
        assert_eq!(cfg.inbounds.len(), 1);
        assert_eq!(cfg.inbounds[0].listen.port(), 1443);
        assert!(cfg.inbounds[0].node.interface_name.is_none());
        assert!(cfg.outbounds[0].routing_mark.is_none());
        assert!(cfg.proxy.tun.is_none());
        assert!(warns.iter().any(|w| w.code == "priv.tproxy.skip"));
        assert!(warns.iter().any(|w| w.code == "priv.tun.disable"));
        assert!(warns.iter().any(|w| w.code == "priv.port.remap" && w.target == "api"));
        assert!(warns.iter().any(|w| w.code == "priv.port.remap" && w.target == "dns"));
        assert!(warns.iter().any(|w| w.code == "priv.socket_bind.ignore_interface"));
        assert!(warns.iter().any(|w| w.code == "priv.socket_bind.ignore_mark"));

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
    enable-auto-route: true
    enable-strict-route: true
    forward-icmp: direct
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
}
