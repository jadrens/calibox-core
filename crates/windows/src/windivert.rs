//! WinDivert, a signed driver with which an administrator takes packets off the network and sends
//! packets of any kind. `WinDivert.dll` loads the driver next to it by itself.
//!
//! <https://reqrypt.org/windivert-doc.html>

use std::ffi::{CString, c_void};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};

use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_DRIVER_BLOCKED, ERROR_DRIVER_FAILED_PRIOR_UNLOAD,
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_IMAGE_HASH, ERROR_NO_DATA, HANDLE,
        INVALID_HANDLE_VALUE,
    },
    System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
};

use crate::driver::{Known, Trusted, context, trusted};
use crate::wide;

/// Most packets that one call receives or sends.
pub const MAX_BATCH: usize = 255;

const LAYER_NETWORK: i32 = 0;
const FLAG_RECV_ONLY: u64 = 0x4;
const FLAG_SEND_ONLY: u64 = 0x8;
const PARAM_QUEUE_LENGTH: i32 = 0;
const PARAM_QUEUE_SIZE: i32 = 2;
const SHUTDOWN_RECV: i32 = 1;
/// Handles do not see packets sent by one with a lower priority, so that of the sender is the
/// highest. Otherwise two ends on one computer could not hear each other.
const PRIORITY_SEND: i16 = 30_000;

const OUTBOUND: u32 = 1 << 17;
const IPV6: u32 = 1 << 20;
const IP_CHECKSUM: u32 = 1 << 21;
const TCP_CHECKSUM: u32 = 1 << 22;

/// `WINDIVERT_ADDRESS`: where a packet came from or goes to.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Address {
    timestamp: i64,
    bits: u32,
    reserved: u32,
    layer_data: [u32; 16],
}

impl Address {
    /// For a packet that leaves this computer, with all checksums filled in.
    pub const OUTBOUND: Self = Self {
        timestamp: 0,
        bits: OUTBOUND | IP_CHECKSUM | TCP_CHECKSUM,
        reserved: 0,
        layer_data: [0; 16],
    };

    /// Outbound address optionally pinned to a specific network interface index (`0` = routed).
    pub const fn outbound_on(if_idx: u32, ipv6: bool) -> Self {
        let mut layer_data = [0u32; 16];
        layer_data[0] = if_idx;
        let bits = OUTBOUND | IP_CHECKSUM | TCP_CHECKSUM | if ipv6 { IPV6 } else { 0 };
        Self {
            timestamp: 0,
            bits,
            reserved: 0,
            layer_data,
        }
    }

    /// The system or the network adapter has verified the TCP checksum.
    pub fn tcp_checksum_verified(&self) -> bool {
        self.bits & TCP_CHECKSUM != 0
    }

    /// Marks the IPv4 and TCP checksums as filled in.
    pub fn set_checksums(&mut self) {
        self.bits |= IP_CHECKSUM | TCP_CHECKSUM;
    }
}

type Open = unsafe extern "C" fn(*const u8, i32, i16, u64) -> HANDLE;
type RecvEx = unsafe extern "C" fn(
    HANDLE,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut Address,
    *mut u32,
    *mut c_void,
) -> i32;
type SendEx = unsafe extern "C" fn(
    HANDLE,
    *const c_void,
    u32,
    *mut u32,
    u64,
    *const Address,
    u32,
    *mut c_void,
) -> i32;
type Shutdown = unsafe extern "C" fn(HANDLE, i32) -> i32;
type SetParam = unsafe extern "C" fn(HANDLE, i32, u64) -> i32;
type Close = unsafe extern "C" fn(HANDLE) -> i32;

#[derive(Clone, Copy)]
struct Library {
    open: Open,
    recv: RecvEx,
    send: SendEx,
    shutdown: Shutdown,
    set_param: SetParam,
    close: Close,
}

/// Version 2.2.2. `tools/package-windows.py` downloads the same files.
const DLL: Known = Known::File("c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2");
const SYS: Known = Known::File("8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2");

/// The files stay open as long as the library is used, as it loads the driver whenever it is not
/// loaded.
struct Loaded {
    library: Library,
    _files: [Trusted; 2],
}

impl Library {
    fn get() -> io::Result<Self> {
        static LOADED: Mutex<Option<Loaded>> = Mutex::new(None);
        let mut loaded = LOADED.lock().unwrap();
        if let Some(loaded) = &*loaded {
            return Ok(loaded.library);
        }
        if cfg!(not(target_arch = "x86_64")) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WinDivert has no driver for this processor; it needs x86-64 Windows",
            ));
        }
        let files = [
            trusted("WinDivert.dll", DLL)?,
            trusted("WinDivert64.sys", SYS)?,
        ];
        let library = Self::load(&files[0].path)?;
        *loaded = Some(Loaded {
            library,
            _files: files,
        });
        Ok(library)
    }

    fn load(path: &Path) -> io::Result<Self> {
        let path = wide(path.as_os_str());
        // SAFETY: `path` is NUL-terminated and absolute. What the library needs comes from Windows.
        let module = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(context(
                "loading WinDivert.dll failed",
                io::Error::last_os_error(),
            ));
        }
        macro_rules! function {
            ($name:literal) => {{
                // SAFETY: the module stays loaded, and the name is NUL-terminated.
                let address = unsafe { GetProcAddress(module, $name.as_ptr().cast()) };
                let address = address.ok_or_else(|| {
                    io::Error::other(format!(
                        "WinDivert.dll lacks {}; version 2.2 is needed",
                        $name.to_str().unwrap_or_default()
                    ))
                })?;
                // SAFETY: the signatures are those of windivert.h 2.2.
                unsafe { std::mem::transmute(address) }
            }};
        }
        Ok(Self {
            open: function!(c"WinDivertOpen"),
            recv: function!(c"WinDivertRecvEx"),
            send: function!(c"WinDivertSendEx"),
            shutdown: function!(c"WinDivertShutdown"),
            set_param: function!(c"WinDivertSetParam"),
            close: function!(c"WinDivertClose"),
        })
    }
}

struct Handle {
    library: Library,
    raw: HANDLE,
}

// SAFETY: WinDivert handles may be used from any thread, also at the same time.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    fn open(filter: &str, priority: i16, flags: u64) -> io::Result<Self> {
        let library = Library::get()?;
        let text = CString::new(filter)?;
        // SAFETY: `text` is NUL-terminated.
        let raw = unsafe { (library.open)(text.as_ptr().cast(), LAYER_NETWORK, priority, flags) };
        if raw == INVALID_HANDLE_VALUE {
            return Err(explain(io::Error::last_os_error()));
        }
        Ok(Self { library, raw })
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is open, and nobody uses it any more.
        unsafe { (self.library.close)(self.raw) };
    }
}

fn explain(error: io::Error) -> io::Error {
    let code = error.raw_os_error().unwrap_or_default() as u32;
    let why = match code {
        ERROR_ACCESS_DENIED => "administrator rights are needed",
        ERROR_FILE_NOT_FOUND => "WinDivert64.sys was not found",
        ERROR_INVALID_IMAGE_HASH => "Windows does not accept the signature of the driver",
        ERROR_DRIVER_BLOCKED => {
            "Windows or security software blocks the driver (Windows Driver Policy)"
        }
        ERROR_DRIVER_FAILED_PRIOR_UNLOAD => "another version of WinDivert is loaded",
        _ => "",
    };
    let text = if why.is_empty() {
        format!("opening WinDivert failed: {error}")
    } else {
        format!("opening WinDivert failed: {why} (error {code})")
    };
    io::Error::new(error.kind(), text)
}

fn validate_recv_buffers(buf_len: usize, addr_count: usize) -> io::Result<(u32, u32)> {
    if addr_count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WinDivert recv requires at least one address slot",
        ));
    }
    let buf_len = u32::try_from(buf_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "WinDivert recv buffer exceeds u32::MAX",
        )
    })?;
    let capped = addr_count.min(MAX_BATCH);
    let addr_bytes = u32::try_from(capped * size_of::<Address>()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "WinDivert address buffer exceeds u32::MAX",
        )
    })?;
    Ok((buf_len, addr_bytes))
}

fn validate_send_buffers(packets_len: usize, count: usize) -> io::Result<(u32, u32)> {
    if count == 0 || count > MAX_BATCH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WinDivert send batch count must be in 1..=MAX_BATCH",
        ));
    }
    let packets_len = u32::try_from(packets_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "WinDivert send buffer exceeds u32::MAX",
        )
    })?;
    let addr_bytes = u32::try_from(count * size_of::<Address>()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "WinDivert address buffer exceeds u32::MAX",
        )
    })?;
    Ok((packets_len, addr_bytes))
}

/// Takes the packets that match a filter off the network.
pub struct Receiver(Handle);

impl Receiver {
    pub fn open(filter: &str) -> io::Result<Self> {
        let handle = Handle::open(filter, 0, FLAG_RECV_ONLY)?;
        for (param, value) in [(PARAM_QUEUE_LENGTH, 16_384), (PARAM_QUEUE_SIZE, 32 << 20)] {
            // SAFETY: the handle is open. Without it the queue is only shorter.
            unsafe { (handle.library.set_param)(handle.raw, param, value) };
        }
        Ok(Self(handle))
    }

    /// Waits for packets, which come one behind the other. Returns their length and number, or
    /// `None` after [`Self::shutdown`].
    pub fn recv(
        &self,
        buf: &mut [u8],
        addresses: &mut [Address],
    ) -> io::Result<Option<(usize, usize)>> {
        let (buf_len, mut size) = validate_recv_buffers(buf.len(), addresses.len())?;
        let mut bytes = 0;
        // SAFETY: both buffers are non-empty and writable for the checked lengths given here.
        let done = unsafe {
            (self.0.library.recv)(
                self.0.raw,
                buf.as_mut_ptr().cast(),
                buf_len,
                &mut bytes,
                0,
                addresses.as_mut_ptr(),
                &mut size,
                std::ptr::null_mut(),
            )
        };
        if done != 0 {
            return Ok(Some((bytes as usize, size as usize / size_of::<Address>())));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NO_DATA as i32) {
            return Ok(None);
        }
        Err(error)
    }

    /// Lets packets pass from now on, and wakes [`Self::recv`].
    pub fn shutdown(&self) {
        // SAFETY: the handle is open.
        unsafe { (self.0.library.shutdown)(self.0.raw, SHUTDOWN_RECV) };
    }
}

/// Takes packets matching a filter off the network so they can be changed and sent on.
pub struct Divert(Handle);

impl Divert {
    pub fn open(filter: &str) -> io::Result<Self> {
        Ok(Self(Handle::open(filter, 0, 0)?))
    }

    /// Waits for one packet, or returns `None` after [`Self::shutdown`].
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, Address)>> {
        let (buf_len, mut size) = validate_recv_buffers(buf.len(), 1)?;
        let mut bytes = 0;
        let mut addr = Address::default();
        // SAFETY: `buf` and `addr` are writable for the checked lengths given here.
        let done = unsafe {
            (self.0.library.recv)(
                self.0.raw,
                buf.as_mut_ptr().cast(),
                buf_len,
                &mut bytes,
                0,
                &mut addr,
                &mut size,
                std::ptr::null_mut(),
            )
        };
        if done != 0 {
            return Ok(Some((bytes as usize, addr)));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NO_DATA as i32) {
            return Ok(None);
        }
        Err(error)
    }

    /// Re-injects one packet along the path recorded in `addr`.
    pub fn send(&self, packet: &[u8], addr: &Address) -> io::Result<()> {
        let (packet_len, addr_bytes) = validate_send_buffers(packet.len(), 1)?;
        // SAFETY: `packet` and `addr` are readable for the checked lengths given here.
        let done = unsafe {
            (self.0.library.send)(
                self.0.raw,
                packet.as_ptr().cast(),
                packet_len,
                std::ptr::null_mut(),
                0,
                addr,
                addr_bytes,
                std::ptr::null_mut(),
            )
        };
        if done == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Lets matching packets pass untouched from now on, and wakes [`Self::recv`].
    pub fn shutdown(&self) {
        // SAFETY: the handle is open.
        unsafe { (self.0.library.shutdown)(self.0.raw, SHUTDOWN_RECV) };
    }
}

/// Sends packets, past the network stack.
pub struct Sender(Handle);

impl Sender {
    /// The one that the whole process shares.
    pub fn shared() -> io::Result<Arc<Self>> {
        static SHARED: Mutex<Weak<Sender>> = Mutex::new(Weak::new());
        let mut shared = SHARED.lock().unwrap();
        if let Some(sender) = shared.upgrade() {
            return Ok(sender);
        }
        let sender = Arc::new(Self(Handle::open("false", PRIORITY_SEND, FLAG_SEND_ONLY)?));
        *shared = Arc::downgrade(&sender);
        Ok(sender)
    }

    /// Sends `count` IP packets that lie one behind the other in `packets`.
    pub fn send(&self, packets: &[u8], count: usize) -> io::Result<()> {
        if count > MAX_BATCH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WinDivert send batch count exceeds MAX_BATCH",
            ));
        }
        const ADDRESSES: [Address; MAX_BATCH] = [Address::OUTBOUND; MAX_BATCH];
        static OUTGOING: [Address; MAX_BATCH] = ADDRESSES;
        self.send_with_addresses(packets, &OUTGOING[..count])
    }

    /// Sends `count` IP packets using an explicit [`Address`] (e.g. pinned to an outbound `IfIdx`).
    pub fn send_on(&self, packets: &[u8], count: usize, addr: Address) -> io::Result<()> {
        if count > MAX_BATCH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WinDivert send batch count exceeds MAX_BATCH",
            ));
        }
        let addresses = [addr; MAX_BATCH];
        self.send_with_addresses(packets, &addresses[..count])
    }

    fn send_with_addresses(&self, packets: &[u8], addresses: &[Address]) -> io::Result<()> {
        let (packets_len, addr_bytes) = validate_send_buffers(packets.len(), addresses.len())?;
        // SAFETY: both buffers are readable for the checked lengths given here.
        let done = unsafe {
            (self.0.library.send)(
                self.0.raw,
                packets.as_ptr().cast(),
                packets_len,
                std::ptr::null_mut(),
                0,
                addresses.as_ptr(),
                addr_bytes,
                std::ptr::null_mut(),
            )
        };
        if done == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn stub_open(_: *const u8, _: i32, _: i16, _: u64) -> HANDLE {
        INVALID_HANDLE_VALUE
    }

    unsafe extern "C" fn stub_recv(
        _: HANDLE,
        _: *mut c_void,
        _: u32,
        _: *mut u32,
        _: u64,
        _: *mut Address,
        _: *mut u32,
        _: *mut c_void,
    ) -> i32 {
        panic!("FFI recv must not be called when buffer validation fails");
    }

    unsafe extern "C" fn stub_send(
        _: HANDLE,
        _: *const c_void,
        _: u32,
        _: *mut u32,
        _: u64,
        _: *const Address,
        _: u32,
        _: *mut c_void,
    ) -> i32 {
        panic!("FFI send must not be called when batch validation fails");
    }

    unsafe extern "C" fn stub_shutdown(_: HANDLE, _: i32) -> i32 {
        1
    }

    unsafe extern "C" fn stub_set_param(_: HANDLE, _: i32, _: u64) -> i32 {
        1
    }

    unsafe extern "C" fn stub_close(_: HANDLE) -> i32 {
        1
    }

    fn stub_handle() -> Handle {
        Handle {
            library: Library {
                open: stub_open,
                recv: stub_recv,
                send: stub_send,
                shutdown: stub_shutdown,
                set_param: stub_set_param,
                close: stub_close,
            },
            raw: INVALID_HANDLE_VALUE,
        }
    }

    #[test]
    fn addresses_have_the_layout_of_windivert_h() {
        assert_eq!(size_of::<Address>(), 80);
        assert_eq!(std::mem::offset_of!(Address, layer_data), 16);
        let mut addr = Address {
            bits: OUTBOUND | (1 << 18),
            layer_data: [7, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ..Default::default()
        };
        assert!(!addr.tcp_checksum_verified());
        addr.set_checksums();
        assert!(addr.tcp_checksum_verified());
        assert_eq!(addr.bits, OUTBOUND | (1 << 18) | IP_CHECKSUM | TCP_CHECKSUM);
        assert_eq!(addr.layer_data[0], 7);
    }

    #[test]
    fn errors_say_what_to_do() {
        let denied = explain(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        assert!(denied.to_string().contains("administrator"), "{denied}");
        let blocked = explain(io::Error::from_raw_os_error(ERROR_DRIVER_BLOCKED as i32));
        assert!(blocked.to_string().contains("1275"), "{blocked}");
    }

    #[test]
    fn batch_and_buffer_bounds_reject_overflow_and_empty_addresses() {
        let sender = Sender(stub_handle());
        let err = sender.send(&[0u8; 40], MAX_BATCH + 1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let err_on = sender
            .send_on(&[0u8; 40], MAX_BATCH + 1, Address::OUTBOUND)
            .unwrap_err();
        assert_eq!(err_on.kind(), io::ErrorKind::InvalidInput);
        let err_zero = sender.send(&[], 0).unwrap_err();
        assert_eq!(err_zero.kind(), io::ErrorKind::InvalidInput);

        let receiver = Receiver(stub_handle());
        let mut buf = [0u8; 64];
        let err_empty = receiver.recv(&mut buf, &mut []).unwrap_err();
        assert_eq!(err_empty.kind(), io::ErrorKind::InvalidInput);

        assert_eq!(
            validate_recv_buffers((u32::MAX as usize) + 1, 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            validate_send_buffers((u32::MAX as usize) + 1, 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let (_, capped_bytes) = validate_recv_buffers(1500, MAX_BATCH + 10).unwrap();
        assert_eq!(capped_bytes as usize, MAX_BATCH * size_of::<Address>());
    }
}
