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
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::{
            FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
            FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_NONE_SET, FWP_MATCH_TYPE, FWP_UINT8, FWP_UINT16,
            FWP_UINT32, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
            FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
            FWPM_CONDITION_FLAGS, FWPM_CONDITION_INTERFACE_INDEX, FWPM_CONDITION_IP_LOCAL_ADDRESS,
            FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
            FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
            FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0,
            FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0,
            FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0,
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

unsafe fn add_filter_in_sublayer(
    engine: HANDLE,
    sublayer: GUID,
    layer: GUID,
    name: &[u16],
    weight: u8,
    action: u32,
    conds: &mut [FWPM_FILTER_CONDITION0],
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
    let mut filter_id: u64 = 0;
    // SAFETY: `engine` is open, `filter` and `conds` live for the call.
    unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut filter_id) }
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
    let mut session_name = to_wide_nul("calibox-core DNS Leak Guard");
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
    // SAFETY: opens a dynamic WFP engine session; kernel destroys rules on close/crash.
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
        tracing::warn!(
            win32 = rc,
            "WFP engine unavailable; continuing without SMHNR port-53 leak guard"
        );
        return None;
    }
    let guard = WfpGuard { engine };

    let mut sublayer_name = to_wide_nul("calibox-core DNS Sublayer");
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER_GUID,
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
    // SAFETY: `guard.engine` is open and `sublayer` is initialized.
    let sl_rc = unsafe { FwpmSubLayerAdd0(guard.engine, &sublayer, std::ptr::null_mut()) };
    if sl_rc != 0 {
        tracing::warn!(
            win32 = sl_rc,
            "failed to register WFP sublayer; continuing without SMHNR port-53 leak guard"
        );
        return None;
    }

    let wide_exe = path_to_wide_nul(&exe_path);
    let mut app_id_raw: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    // SAFETY: `wide_exe` is NUL-terminated UTF-16.
    let app_rc = unsafe { FwpmGetAppIdFromFileName0(wide_exe.as_ptr(), &mut app_id_raw) };
    if app_rc != 0 || app_id_raw.is_null() {
        tracing::warn!(
            win32 = app_rc,
            "FwpmGetAppIdFromFileName0 failed; skipping WFP DNS leak guard to avoid blocking self"
        );
        return None;
    }
    let app_id = AppIdBlob(app_id_raw);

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
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id.0 },
                    },
                },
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
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: lo_val,
                },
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
    let mut session_name = to_wide_nul("calibox-core TUN Relay Guard");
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
    ensure!(
        rc == 0 && !engine.is_null(),
        "open dynamic WFP session for TUN relay failed (win32=0x{rc:08x})"
    );
    let guard = WfpGuard { engine };

    let mut sublayer_name = to_wide_nul("calibox-core TUN Relay Sublayer");
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: RELAY_SUBLAYER_GUID,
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
    // SAFETY: `guard.engine` is open and `sublayer` is initialized.
    let sl_rc = unsafe { FwpmSubLayerAdd0(guard.engine, &sublayer, std::ptr::null_mut()) };
    ensure!(
        sl_rc == 0,
        "register WFP TUN relay sublayer failed (win32=0x{sl_rc:08x})"
    );

    let wide_exe = path_to_wide_nul(&exe_path);
    let mut app_id_raw: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    // SAFETY: `wide_exe` is NUL-terminated UTF-16.
    let app_rc = unsafe { FwpmGetAppIdFromFileName0(wide_exe.as_ptr(), &mut app_id_raw) };
    ensure!(
        app_rc == 0 && !app_id_raw.is_null(),
        "FwpmGetAppIdFromFileName0 failed for TUN relay guard (win32=0x{app_rc:08x})"
    );
    let app_id = AppIdBlob(app_id_raw);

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
        match (ep.tcp_local.ip(), ep.peer_ip) {
            (IpAddr::V4(local_v4), IpAddr::V4(peer_v4)) => {
                let mut local_mask = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes(local_v4.octets()),
                    mask: u32::MAX,
                };
                let mut peer_mask = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes(peer_v4.octets()),
                    mask: u32::MAX,
                };
                for &(proto, port) in &ports[..count] {
                    let local_cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v4AddrMask: &mut local_mask,
                            },
                        },
                    };
                    let peer_cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v4AddrMask: &mut peer_mask,
                            },
                        },
                    };
                    let mut allow_conds = [
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_ALE_APP_ID,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_BYTE_BLOB_TYPE,
                                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id.0 },
                            },
                        },
                        make_u32_cond(FWPM_CONDITION_INTERFACE_INDEX, tun_if_index),
                        make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, proto),
                        local_cond,
                        make_u16_cond(FWPM_CONDITION_IP_LOCAL_PORT, port),
                        peer_cond,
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
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                            &allow_name,
                            15,
                            FWP_ACTION_PERMIT,
                            &mut allow_conds,
                        )
                    };
                    ensure!(
                        rc_wf == 0 || rc_wf == FWP_E_SUBLAYER_DOES_NOT_EXIST,
                        "add WFP firewall relay permit filter failed (win32=0x{rc_wf:08x})"
                    );
                    let rc_allow = unsafe {
                        add_filter_in_sublayer(
                            guard.engine,
                            RELAY_SUBLAYER_GUID,
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                            &allow_name,
                            15,
                            FWP_ACTION_PERMIT,
                            &mut allow_conds,
                        )
                    };
                    let mut block_conds = [
                        make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, proto),
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_V4_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v4AddrMask: &mut local_mask,
                                },
                            },
                        },
                        make_u16_cond(FWPM_CONDITION_IP_LOCAL_PORT, port),
                    ];
                    let rc_block = unsafe {
                        add_filter_in_sublayer(
                            guard.engine,
                            RELAY_SUBLAYER_GUID,
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                            &block_name,
                            14,
                            FWP_ACTION_BLOCK,
                            &mut block_conds,
                        )
                    };
                    ensure!(
                        rc_allow == 0 && rc_block == 0,
                        "add WFP IPv4 relay isolation filters failed (allow=0x{rc_allow:08x}, block=0x{rc_block:08x})"
                    );
                }
            }
            (IpAddr::V6(local_v6), IpAddr::V6(peer_v6)) => {
                let mut local_mask = FWP_V6_ADDR_AND_MASK {
                    addr: local_v6.octets(),
                    prefixLength: 128,
                };
                let mut peer_mask = FWP_V6_ADDR_AND_MASK {
                    addr: peer_v6.octets(),
                    prefixLength: 128,
                };
                for &(proto, port) in &ports[..count] {
                    let local_cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v6AddrMask: &mut local_mask,
                            },
                        },
                    };
                    let peer_cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v6AddrMask: &mut peer_mask,
                            },
                        },
                    };
                    let mut allow_conds = [
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_ALE_APP_ID,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_BYTE_BLOB_TYPE,
                                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id.0 },
                            },
                        },
                        make_u32_cond(FWPM_CONDITION_INTERFACE_INDEX, tun_if_index),
                        make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, proto),
                        local_cond,
                        make_u16_cond(FWPM_CONDITION_IP_LOCAL_PORT, port),
                        peer_cond,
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
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                            &allow_name,
                            15,
                            FWP_ACTION_PERMIT,
                            &mut allow_conds,
                        )
                    };
                    ensure!(
                        rc_wf == 0 || rc_wf == FWP_E_SUBLAYER_DOES_NOT_EXIST,
                        "add WFP IPv6 firewall relay permit filter failed (win32=0x{rc_wf:08x})"
                    );
                    let rc_allow = unsafe {
                        add_filter_in_sublayer(
                            guard.engine,
                            RELAY_SUBLAYER_GUID,
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                            &allow_name,
                            15,
                            FWP_ACTION_PERMIT,
                            &mut allow_conds,
                        )
                    };
                    let mut block_conds = [
                        make_u8_cond(FWPM_CONDITION_IP_PROTOCOL, proto),
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_V6_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v6AddrMask: &mut local_mask,
                                },
                            },
                        },
                        make_u16_cond(FWPM_CONDITION_IP_LOCAL_PORT, port),
                    ];
                    let rc_block = unsafe {
                        add_filter_in_sublayer(
                            guard.engine,
                            RELAY_SUBLAYER_GUID,
                            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                            &block_name,
                            14,
                            FWP_ACTION_BLOCK,
                            &mut block_conds,
                        )
                    };
                    ensure!(
                        rc_allow == 0 && rc_block == 0,
                        "add WFP IPv6 relay isolation filters failed (allow=0x{rc_allow:08x}, block=0x{rc_block:08x})"
                    );
                }
            }
            _ => bail!("mixed IP families in TUN relay WFP guard"),
        }
    }

    tracing::debug!(tun_if_index, "installed dynamic WFP TUN relay guard");
    Ok(guard)
}
