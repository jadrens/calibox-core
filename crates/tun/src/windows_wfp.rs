//! Dynamic Windows Filtering Platform (WFP) sessions (`FWPM_SESSION_FLAG_DYNAMIC`) for
//! non-Wintun port-53 DNS leak prevention and Wintun kernel-stack (`mixed`/`system`) relay
//! inbound isolation. The kernel destroys every sublayer and filter automatically if the
//! process exits or crashes.

use std::{
    ffi::c_void,
    net::{IpAddr, SocketAddr},
    os::windows::ffi::OsStrExt,
    path::Path,
};

use anyhow::{Result, bail, ensure};
use ipnet::IpNet;
use parking_lot::Mutex;
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::{
            FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
            FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_FLAGS_NONE_SET, FWP_MATCH_TYPE,
            FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
            FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0,
            FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_INTERFACE_INDEX,
            FWPM_CONDITION_IP_LOCAL_ADDRESS, FWPM_CONDITION_IP_LOCAL_PORT,
            FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
            FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0,
            FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
            FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
            FwpmTransactionBegin0, FwpmTransactionCommit0,
        },
        Networking::WinSock::{IPPROTO_TCP, IPPROTO_UDP},
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

// Fixed sublayer GUID identifying Calibox's dynamic DNS leak-guard sublayer.
const SUBLAYER_GUID: GUID = GUID::from_u128(0x9a4b_7f21_3c8e_4d19_a6b2_0e5d_8c11_2026);
// Dynamic sublayer guarding Wintun kernel-relay listeners against local/external direct access.
const RELAY_SUBLAYER_GUID: GUID = GUID::from_u128(0x9a4b_7f21_3c8e_4d19_a6b2_0e5d_8c11_2027);
// Dynamic sublayer that keeps other programs from going around the TUN, for `strict-route`.
const STRICT_SUBLAYER_GUID: GUID = GUID::from_u128(0x9a4b_7f21_3c8e_4d19_a6b2_0e5d_8c11_2028);
// Built-in MPSSVC Windows Firewall sublayer; cross-sublayer WFP arbitration treats MPSSVC_WF's
// default inbound block as a veto over custom sublayers, so the narrow dynamic permit rule must
// also be placed here at higher weight to override the default inbound block without netsh.
const MPSSVC_WF_SUBLAYER_GUID: GUID = GUID::from_u128(0xb3cd_d441_af90_41ba_a745_7c60_08ff_2301);
const FWP_E_SUBLAYER_DOES_NOT_EXIST: u32 = 0x8032_0007;

/// RAII wrapper holding a dynamic WFP engine handle (`FWPM_SESSION_FLAG_DYNAMIC`).
pub(crate) struct WfpGuard {
    engine: HANDLE,
}

// SAFETY: WFP engine handles are thread-safe kernel RPC handles closed once on Drop.
unsafe impl Send for WfpGuard {}
unsafe impl Sync for WfpGuard {}

impl Drop for WfpGuard {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            // SAFETY: handle returned by FwpmEngineOpen0.
            unsafe {
                FwpmEngineClose0(self.engine);
            }
        }
    }
}

struct AppIdBlob(*mut FWP_BYTE_BLOB);
impl Drop for AppIdBlob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut ptr: *mut c_void = self.0.cast();
            // SAFETY: pointer allocated by FwpmGetAppIdFromFileName0.
            unsafe {
                FwpmFreeMemory0(&mut ptr);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn path_to_wide_nul(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn make_u8_cond(field: GUID, val: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: val },
        },
    }
}

fn make_u16_cond(field: GUID, val: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: val },
        },
    }
}

fn make_u32_match_cond(
    field: GUID,
    match_type: FWP_MATCH_TYPE,
    val: u32,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint32: val },
        },
    }
}

fn make_u32_cond(field: GUID, val: u32) -> FWPM_FILTER_CONDITION0 {
    make_u32_match_cond(field, FWP_MATCH_EQUAL, val)
}

fn make_blob_cond(field: GUID, blob: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
        },
    }
}

fn make_addr_cond(field: GUID, val: FWP_CONDITION_VALUE0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: val,
    }
}

fn open_dynamic_engine(title: &str) -> std::result::Result<WfpGuard, u32> {
    let mut session_name = to_wide_nul(title);
    let session = FWPM_SESSION0 {
        sessionKey: GUID::from_u128(0),
        displayData: FWPM_DISPLAY_DATA0 {
            name: session_name.as_mut_ptr(),
            description: std::ptr::null_mut(),
        },
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        txnWaitTimeoutInMSec: 0,
        processId: 0,
        sid: std::ptr::null_mut(),
        username: std::ptr::null_mut(),
        kernelMode: 0,
    };
    let mut engine: HANDLE = std::ptr::null_mut();
    // SAFETY: opens a dynamic WFP engine session; kernel destroys rules on close or crash.
    let rc = unsafe {
        FwpmEngineOpen0(
            std::ptr::null(),
            RPC_C_AUTHN_WINNT,
            std::ptr::null(),
            &session,
            &mut engine,
        )
    };
    if rc != 0 || engine.is_null() {
        return Err(rc);
    }
    Ok(WfpGuard { engine })
}

fn register_sublayer(engine: HANDLE, key: GUID, title: &str) -> u32 {
    let mut sublayer_name = to_wide_nul(title);
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: sublayer_name.as_mut_ptr(),
            description: std::ptr::null_mut(),
        },
        flags: 0,
        providerKey: std::ptr::null_mut(),
        providerData: FWP_BYTE_BLOB {
            size: 0,
            data: std::ptr::null_mut(),
        },
        weight: 0x7fff,
    };
    // SAFETY: `engine` is open and `sublayer` is initialized.
    unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) }
}

fn exe_app_id(exe_path: &Path) -> std::result::Result<AppIdBlob, u32> {
    let wide_exe = path_to_wide_nul(exe_path);
    let mut app_id_raw: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    // SAFETY: `wide_exe` is NUL-terminated UTF-16.
    let rc = unsafe { FwpmGetAppIdFromFileName0(wide_exe.as_ptr(), &mut app_id_raw) };
    if rc != 0 || app_id_raw.is_null() {
        return Err(rc);
    }
    Ok(AppIdBlob(app_id_raw))
}

unsafe fn add_filter_in_sublayer(
    engine: HANDLE,
    sublayer: GUID,
    layer: GUID,
    name: &[u16],
    weight: u8,
    action: u32,
    conds: &mut [FWPM_FILTER_CONDITION0],
) -> u32 {
    let mut filter_id = 0;
    // SAFETY: the requirements are those of this function.
    unsafe {
        add_filter_with_id(
            engine,
            sublayer,
            layer,
            name,
            weight,
            action,
            conds,
            &mut filter_id,
        )
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn add_filter_with_id(
    engine: HANDLE,
    sublayer: GUID,
    layer: GUID,
    name: &[u16],
    weight: u8,
    action: u32,
    conds: &mut [FWPM_FILTER_CONDITION0],
    filter_id: &mut u64,
) -> u32 {
    let filter = FWPM_FILTER0 {
        filterKey: GUID::from_u128(0),
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_ptr().cast_mut(),
            description: std::ptr::null_mut(),
        },
        flags: 0,
        providerKey: std::ptr::null_mut(),
        providerData: FWP_BYTE_BLOB {
            size: 0,
            data: std::ptr::null_mut(),
        },
        layerKey: layer,
        subLayerKey: sublayer,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: weight },
        },
        numFilterConditions: conds.len() as u32,
        filterCondition: conds.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: action,
            Anonymous: Default::default(),
        },
        Anonymous: Default::default(),
        reserved: std::ptr::null_mut(),
        filterId: 0,
        effectiveWeight: Default::default(),
    };
    // SAFETY: `engine` is open, `filter` and `conds` live for the call.
    unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), filter_id) }
}

unsafe fn add_filter(
    engine: HANDLE,
    layer: GUID,
    name: &[u16],
    weight: u8,
    action: u32,
    conds: &mut [FWPM_FILTER_CONDITION0],
) -> u32 {
    // SAFETY: forwards to `add_filter_in_sublayer` with `SUBLAYER_GUID`.
    unsafe { add_filter_in_sublayer(engine, SUBLAYER_GUID, layer, name, weight, action, conds) }
}

/// Install a best-effort dynamic WFP session permitting port-53 DNS only from `current_exe()`,
/// over the Wintun adapter (`tun_if_index`), or to loopback (`127.0.0.0/8`, `::1/128`).
pub(crate) fn install_dns_leak_guard(tun_if_index: u32) -> Option<WfpGuard> {
    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(error) => {
            tracing::warn!(%error, "skipping WFP DNS leak guard: cannot resolve current exe");
            return None;
        }
    };
    let guard = match open_dynamic_engine("calibox-core DNS Leak Guard") {
        Ok(g) => g,
        Err(rc) => {
            tracing::warn!(
                win32 = rc,
                "WFP engine unavailable; continuing without SMHNR port-53 leak guard"
            );
            return None;
        }
    };

    let sl_rc = register_sublayer(guard.engine, SUBLAYER_GUID, "calibox-core DNS Sublayer");
    if sl_rc != 0 {
        tracing::warn!(
            win32 = sl_rc,
            "failed to register WFP sublayer; continuing without SMHNR port-53 leak guard"
        );
        return None;
    }

    let app_id = match exe_app_id(&exe_path) {
        Ok(id) => id,
        Err(app_rc) => {
            tracing::warn!(
                win32 = app_rc,
                "FwpmGetAppIdFromFileName0 failed; skipping WFP DNS leak guard to avoid blocking self"
            );
            return None;
        }
    };

    let name_self = to_wide_nul("calibox-core allow self DNS");
    let name_tun = to_wide_nul("calibox-core allow Wintun DNS");
    let name_lo = to_wide_nul("calibox-core allow loopback DNS");
    let name_block = to_wide_nul("calibox-core block non-Wintun DNS");

    let mut v4_loopback = FWP_V4_ADDR_AND_MASK {
        addr: u32::from_be_bytes([127, 0, 0, 0]),
        mask: u32::from_be_bytes([255, 0, 0, 0]),
    };
    let mut v6_loopback = FWP_V6_ADDR_AND_MASK {
        addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        prefixLength: 128,
    };

    for (layer, is_v6) in [
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, false),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, true),
    ] {
        for proto in [IPPROTO_UDP as u8, IPPROTO_TCP as u8] {
            // Permit self (highest weight = 15).
            let mut self_conds = [
                make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, proto),
                make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, 53),
                make_blob_cond(FWPM_CONDITION_ALE_APP_ID, app_id.0),
            ];
            let rc1 = unsafe {
                add_filter(
                    guard.engine,
                    layer,
                    &name_self,
                    15,
                    FWP_ACTION_PERMIT,
                    &mut self_conds,
                )
            };
            // Permit Wintun interface (weight = 14).
            let mut tun_conds = [
                make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, proto),
                make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, 53),
                make_u32_cond(FWPM_CONDITION_INTERFACE_INDEX, tun_if_index),
            ];
            let rc2 = unsafe {
                add_filter(
                    guard.engine,
                    layer,
                    &name_tun,
                    14,
                    FWP_ACTION_PERMIT,
                    &mut tun_conds,
                )
            };
            // Permit loopback (weight = 14).
            let lo_val = if is_v6 {
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut v6_loopback,
                    },
                }
            } else {
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut v4_loopback,
                    },
                }
            };
            let mut lo_conds = [
                make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, proto),
                make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, 53),
                make_addr_cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, lo_val),
            ];
            let rc3 = unsafe {
                add_filter(
                    guard.engine,
                    layer,
                    &name_lo,
                    14,
                    FWP_ACTION_PERMIT,
                    &mut lo_conds,
                )
            };
            // Block all other port-53 traffic (weight = 1).
            let mut block_conds = [
                make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, proto),
                make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, 53),
            ];
            let rc4 = unsafe {
                add_filter(
                    guard.engine,
                    layer,
                    &name_block,
                    1,
                    FWP_ACTION_BLOCK,
                    &mut block_conds,
                )
            };
            if rc1 != 0 || rc2 != 0 || rc3 != 0 || rc4 != 0 {
                tracing::warn!(
                    rc1,
                    rc2,
                    rc3,
                    rc4,
                    is_v6,
                    proto,
                    "failed to add WFP DNS leak-guard filters; rolling back dynamic session"
                );
                return None;
            }
        }
    }

    tracing::info!(
        tun_if_index,
        "installed dynamic WFP port-53 SMHNR DNS leak guard"
    );
    Some(guard)
}

pub(crate) struct RelayEndpoint {
    pub tcp_local: SocketAddr,
    pub udp_port: Option<u16>,
    pub peer_ip: IpAddr,
}

/// Install a dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`) for `mixed`/`system` TUN relays:
/// 1. Permits inbound packets to each relay port in `MPSSVC_WF_SUBLAYER_GUID` and
///    `RELAY_SUBLAYER_GUID` only when addressed to `current_exe()`, arriving on `tun_if_index`
///    from `peer_ip`, and not via local loopback.
/// 2. Blocks all other inbound or local-loopback packets to those `(tun_ip, port)` pairs in
///    `RELAY_SUBLAYER_GUID`, so neither LAN hosts nor other local programs can connect directly.
pub(crate) fn install_relay_guard(
    tun_if_index: u32,
    endpoints: &[RelayEndpoint],
) -> Result<WfpGuard> {
    let exe_path = std::env::current_exe()?;
    let guard = open_dynamic_engine("calibox-core TUN Relay Guard").map_err(|rc| {
        anyhow::anyhow!("open dynamic WFP session for TUN relay failed (win32=0x{rc:08x})")
    })?;

    let sl_rc = register_sublayer(
        guard.engine,
        RELAY_SUBLAYER_GUID,
        "calibox-core TUN Relay Sublayer",
    );
    ensure!(
        sl_rc == 0,
        "register WFP TUN relay sublayer failed (win32=0x{sl_rc:08x})"
    );

    let app_id = exe_app_id(&exe_path).map_err(|app_rc| {
        anyhow::anyhow!(
            "FwpmGetAppIdFromFileName0 failed for TUN relay guard (win32=0x{app_rc:08x})"
        )
    })?;

    let allow_name = to_wide_nul("calibox-core allow Wintun relay");
    let block_name = to_wide_nul("calibox-core block non-Wintun relay");

    for ep in endpoints {
        let mut ports = [(IPPROTO_TCP as u8, ep.tcp_local.port()), (0, 0)];
        let count = if let Some(udp_port) = ep.udp_port {
            ports[1] = (IPPROTO_UDP as u8, udp_port);
            2
        } else {
            1
        };
        let (mut v4_local, mut v4_peer);
        let (mut v6_local, mut v6_peer);
        let (layer, local_val, peer_val, wf_label, family) = match (ep.tcp_local.ip(), ep.peer_ip) {
            (IpAddr::V4(local_v4), IpAddr::V4(peer_v4)) => {
                v4_local = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes(local_v4.octets()),
                    mask: u32::MAX,
                };
                v4_peer = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes(peer_v4.octets()),
                    mask: u32::MAX,
                };
                (
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &mut v4_local,
                        },
                    },
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &mut v4_peer,
                        },
                    },
                    "firewall ",
                    "IPv4",
                )
            }
            (IpAddr::V6(local_v6), IpAddr::V6(peer_v6)) => {
                v6_local = FWP_V6_ADDR_AND_MASK {
                    addr: local_v6.octets(),
                    prefixLength: 128,
                };
                v6_peer = FWP_V6_ADDR_AND_MASK {
                    addr: peer_v6.octets(),
                    prefixLength: 128,
                };
                (
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut v6_local,
                        },
                    },
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut v6_peer,
                        },
                    },
                    "IPv6 firewall ",
                    "IPv6",
                )
            }
            _ => bail!("mixed IP families in TUN relay WFP guard"),
        };

        for &(proto, port) in &ports[..count] {
            let mut allow_conds = [
                make_blob_cond(FWPM_CONDITION_ALE_APP_ID, app_id.0),
                make_u32_cond(FWPM_CONDITION_INTERFACE_INDEX, tun_if_index),
                make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, proto),
                make_addr_cond(FWPM_CONDITION_IP_LOCAL_ADDRESS, local_val),
                make_u16_cond(FWPM_CONDITION_IP_LOCAL_PORT, port),
                make_addr_cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, peer_val),
                make_u32_match_cond(
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_NONE_SET,
                    FWP_CONDITION_FLAG_IS_LOOPBACK,
                ),
            ];
            // SAFETY: `guard.engine` is open and condition pointees outlive each call.
            let rc_wf = unsafe {
                add_filter_in_sublayer(
                    guard.engine,
                    MPSSVC_WF_SUBLAYER_GUID,
                    layer,
                    &allow_name,
                    15,
                    FWP_ACTION_PERMIT,
                    &mut allow_conds,
                )
            };
            ensure!(
                rc_wf == 0 || rc_wf == FWP_E_SUBLAYER_DOES_NOT_EXIST,
                "add WFP {wf_label}relay permit filter failed (win32=0x{rc_wf:08x})"
            );
            let rc_allow = unsafe {
                add_filter_in_sublayer(
                    guard.engine,
                    RELAY_SUBLAYER_GUID,
                    layer,
                    &allow_name,
                    15,
                    FWP_ACTION_PERMIT,
                    &mut allow_conds,
                )
            };
            let mut block_conds = [
                make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, proto),
                make_addr_cond(FWPM_CONDITION_IP_LOCAL_ADDRESS, local_val),
                make_u16_cond(FWPM_CONDITION_IP_LOCAL_PORT, port),
            ];
            let rc_block = unsafe {
                add_filter_in_sublayer(
                    guard.engine,
                    RELAY_SUBLAYER_GUID,
                    layer,
                    &block_name,
                    14,
                    FWP_ACTION_BLOCK,
                    &mut block_conds,
                )
            };
            ensure!(
                rc_allow == 0 && rc_block == 0,
                "add WFP {family} relay isolation filters failed (allow=0x{rc_allow:08x}, block=0x{rc_block:08x})"
            );
        }
    }

    tracing::debug!(tun_if_index, "installed dynamic WFP TUN relay guard");
    Ok(guard)
}

/// An interface that leads to the internet without the TUN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bypass {
    pub if_index: u32,
    pub ipv6: bool,
    /// The networks that programs may still reach through it.
    pub allowed: Vec<IpNet>,
}

/// Keeps other programs from using an interface directly, for `strict-route`. The routes do not
/// stop a program that binds its socket to an interface or to the address of one.
///
/// Only new TCP connections and UDP flows that start here are blocked. What other hosts open to
/// this one still gets its replies.
pub(crate) struct StrictGuard {
    guard: WfpGuard,
    app_id: AppIdBlob,
    active: Mutex<(Vec<Bypass>, Vec<u64>)>,
}

// SAFETY: `app_id` is only read after its creation, and freed once on Drop.
unsafe impl Send for StrictGuard {}
unsafe impl Sync for StrictGuard {}

impl StrictGuard {
    pub(crate) fn open() -> Result<Self> {
        let app_id = exe_app_id(&std::env::current_exe()?)
            .map_err(|rc| anyhow::anyhow!("no WFP application ID (win32=0x{rc:08x})"))?;
        let guard = open_dynamic_engine("calibox-core strict route")
            .map_err(|rc| anyhow::anyhow!("cannot open a WFP session (win32=0x{rc:08x})"))?;
        let rc = register_sublayer(
            guard.engine,
            STRICT_SUBLAYER_GUID,
            "calibox-core strict route",
        );
        ensure!(rc == 0, "cannot add a WFP sublayer (win32=0x{rc:08x})");
        Ok(Self {
            guard,
            app_id,
            active: Mutex::default(),
        })
    }

    /// Replaces all filters in one step, so that nothing gets through in between.
    pub(crate) fn update(&self, bypasses: Vec<Bypass>) -> Result<()> {
        let mut active = self.active.lock();
        if active.0 == bypasses {
            return Ok(());
        }
        let engine = self.guard.engine;
        // SAFETY: `engine` is open.
        let rc = unsafe { FwpmTransactionBegin0(engine, 0) };
        ensure!(rc == 0, "cannot begin a WFP transaction (win32=0x{rc:08x})");
        let filters = self.replace(&active.1, &bypasses).and_then(|filters| {
            // SAFETY: a transaction is open.
            let rc = unsafe { FwpmTransactionCommit0(engine) };
            ensure!(rc == 0, "cannot commit WFP filters (win32=0x{rc:08x})");
            Ok(filters)
        });
        match filters {
            Ok(filters) => {
                tracing::info!(?bypasses, "only the TUN leads to the internet now");
                *active = (bypasses, filters);
                Ok(())
            }
            Err(error) => {
                // SAFETY: `engine` is open. This does nothing if no transaction is.
                unsafe { FwpmTransactionAbort0(engine) };
                Err(error)
            }
        }
    }

    fn replace(&self, old: &[u64], bypasses: &[Bypass]) -> Result<Vec<u64>> {
        for &id in old {
            // SAFETY: `engine` is open.
            let rc = unsafe { FwpmFilterDeleteById0(self.guard.engine, id) };
            ensure!(rc == 0, "cannot delete a WFP filter (win32=0x{rc:08x})");
        }
        let name = to_wide_nul("calibox-core strict route");
        let mut filters = Vec::new();
        let mut add = |ipv6: bool, weight, action, conds: &mut [FWPM_FILTER_CONDITION0]| {
            let layer = if ipv6 {
                FWPM_LAYER_ALE_AUTH_CONNECT_V6
            } else {
                FWPM_LAYER_ALE_AUTH_CONNECT_V4
            };
            let mut id = 0;
            // SAFETY: `engine` is open, and what `conds` points to outlives the call.
            let rc = unsafe {
                add_filter_with_id(
                    self.guard.engine,
                    STRICT_SUBLAYER_GUID,
                    layer,
                    &name,
                    weight,
                    action,
                    conds,
                    &mut id,
                )
            };
            ensure!(rc == 0, "cannot add a WFP filter (win32=0x{rc:08x})");
            filters.push(id);
            Ok(())
        };
        // Conditions on the same field are alternatives, those on different fields must all match.
        let tcp = make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_TCP as u8);
        let udp = make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP as u8);
        for (ipv6, dhcp) in [(false, 67), (true, 547)] {
            let this = make_blob_cond(FWPM_CONDITION_ALE_APP_ID, self.app_id.0);
            add(ipv6, 15, FWP_ACTION_PERMIT, &mut [this])?;
            let loopback = make_u32_match_cond(
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                FWP_CONDITION_FLAG_IS_LOOPBACK,
            );
            add(ipv6, 15, FWP_ACTION_PERMIT, &mut [loopback])?;
            let dhcp = make_u16_cond(FWPM_CONDITION_IP_REMOTE_PORT, dhcp);
            add(ipv6, 15, FWP_ACTION_PERMIT, &mut [udp, dhcp])?;
        }
        for bypass in bypasses {
            let interface = make_u32_cond(FWPM_CONDITION_INTERFACE_INDEX, bypass.if_index);
            for net in &bypass.allowed {
                let (mut v4, mut v6);
                let value = match net {
                    IpNet::V4(net) => {
                        v4 = FWP_V4_ADDR_AND_MASK {
                            addr: net.network().into(),
                            mask: net.netmask().into(),
                        };
                        FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v4AddrMask: &mut v4,
                            },
                        }
                    }
                    IpNet::V6(net) => {
                        v6 = FWP_V6_ADDR_AND_MASK {
                            addr: net.network().octets(),
                            prefixLength: net.prefix_len(),
                        };
                        FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v6AddrMask: &mut v6,
                            },
                        }
                    }
                };
                let remote = make_addr_cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, value);
                add(bypass.ipv6, 14, FWP_ACTION_PERMIT, &mut [interface, remote])?;
            }
            add(bypass.ipv6, 1, FWP_ACTION_BLOCK, &mut [interface, tcp, udp])?;
        }
        Ok(filters)
    }
}
