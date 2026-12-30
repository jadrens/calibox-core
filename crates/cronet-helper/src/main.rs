//! Shows how libcronet opens a QUIC connection, for `fingerprint: cronet` of `adtp-udp-quic`.
//!
//! ```text
//! calibox-cronet-helper <libcronet> <server name>
//! ```
//!
//! libcronet connects to a socket on the loopback interface, so nothing leaves this computer. Each
//! datagram that arrives there goes to stdout behind its length in two bytes, big-endian. The core
//! stops this program when it has seen enough. If the core is gone, the next write fails.
//!
//! The declarations below follow the public C headers of Cronet (`cronet.idl_c.h`, `cronet_c.h`,
//! `bidirectional_stream_c.h`).

use std::error::Error;
use std::ffi::{CString, c_char, c_int, c_void};
use std::io::Write;
use std::net::{Ipv4Addr, UdpSocket};
use std::ptr;

use libloading::Library;

#[repr(C)]
struct HeaderArray {
    count: usize,
    capacity: usize,
    headers: *mut c_void,
}

type OnEvent = extern "C" fn(*mut c_void);
type OnHeaders = extern "C" fn(*mut c_void, *const HeaderArray, *const c_char);
type OnRead = extern "C" fn(*mut c_void, *mut c_char, c_int);
type OnWritten = extern "C" fn(*mut c_void, *const c_char);
type OnTrailers = extern "C" fn(*mut c_void, *const HeaderArray);
type OnFailed = extern "C" fn(*mut c_void, c_int);

/// `bidirectional_stream_callback`
#[repr(C)]
struct Callbacks {
    ready: OnEvent,
    headers: OnHeaders,
    read: OnRead,
    written: OnWritten,
    trailers: OnTrailers,
    succeeded: OnEvent,
    failed: OnFailed,
    canceled: OnEvent,
}

static CALLBACKS: Callbacks = {
    extern "C" fn event(_: *mut c_void) {}
    extern "C" fn headers(_: *mut c_void, _: *const HeaderArray, _: *const c_char) {}
    extern "C" fn read(_: *mut c_void, _: *mut c_char, _: c_int) {}
    extern "C" fn written(_: *mut c_void, _: *const c_char) {}
    extern "C" fn trailers(_: *mut c_void, _: *const HeaderArray) {}
    extern "C" fn failed(_: *mut c_void, error: c_int) {
        eprintln!("the connection failed with net error {error}");
        std::process::exit(1);
    }
    Callbacks {
        ready: event,
        headers,
        read,
        written,
        trailers,
        succeeded: event,
        failed,
        canceled: event,
    }
};

fn main() {
    let mut args = std::env::args_os().skip(1);
    let (Some(library), Some(name), None) = (args.next(), args.next(), args.next()) else {
        eprintln!("usage: calibox-cronet-helper <libcronet> <server name>");
        std::process::exit(2);
    };
    let result = (|| {
        let name = name.into_string().map_err(|_| "not a server name")?;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        connect(&library, &name, socket.local_addr()?.port())?;
        print_datagrams(&socket)
    })();
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn print_datagrams(socket: &UdpSocket) -> Result<(), Box<dyn Error>> {
    let mut buf = [0; u16::MAX as usize];
    let mut out = std::io::stdout().lock();
    loop {
        let len = socket.recv(&mut buf)?;
        out.write_all(&(len as u16).to_be_bytes())?;
        out.write_all(&buf[..len])?;
        out.flush()?;
    }
}

/// Start a connection for `https://name/` that goes to `port` of the loopback interface.
fn connect(library: &std::ffi::OsStr, name: &str, port: u16) -> Result<(), Box<dyn Error>> {
    // The name becomes part of a URL and of JSON.
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err("not a server name".into());
    }
    let options = CString::new(format!(
        r#"{{"HostResolverRules":{{"host_resolver_rules":"MAP * 127.0.0.1:{port}"}}}}"#
    ))?;
    let url = CString::new(format!("https://{name}/"))?;
    let name = CString::new(name)?;

    // SAFETY: the user put this library next to the core to have it loaded. It stays loaded, as its
    // threads run until the process ends.
    let library: &'static Library = Box::leak(Box::new(unsafe { Library::new(library) }?));
    macro_rules! function {
        ($name:literal, fn($($arg:ty),*) $(-> $ret:ty)?) => {
            // SAFETY: the type is that of the public header.
            *unsafe { library.get::<unsafe extern "C" fn($($arg),*) $(-> $ret)?>($name) }?
        };
    }
    type Ptr = *mut c_void;
    let new_engine = function!("Cronet_Engine_Create", fn() -> Ptr);
    let new_params = function!("Cronet_EngineParams_Create", fn() -> Ptr);
    let set_check = function!("Cronet_EngineParams_enable_check_result_set", fn(Ptr, bool));
    let set_quic = function!("Cronet_EngineParams_enable_quic_set", fn(Ptr, bool));
    let set_options = function!(
        "Cronet_EngineParams_experimental_options_set",
        fn(Ptr, *const c_char)
    );
    let new_hint = function!("Cronet_QuicHint_Create", fn() -> Ptr);
    let set_host = function!("Cronet_QuicHint_host_set", fn(Ptr, *const c_char));
    let set_port = function!("Cronet_QuicHint_port_set", fn(Ptr, i32));
    let set_alternate = function!("Cronet_QuicHint_alternate_port_set", fn(Ptr, i32));
    let add_hint = function!("Cronet_EngineParams_quic_hints_add", fn(Ptr, Ptr));
    let start_engine = function!("Cronet_Engine_StartWithParams", fn(Ptr, Ptr) -> c_int);
    let stream_engine = function!("Cronet_Engine_GetStreamEngine", fn(Ptr) -> Ptr);
    let new_stream = function!(
        "bidirectional_stream_create",
        fn(Ptr, Ptr, *const Callbacks) -> Ptr
    );
    let start_stream = function!(
        "bidirectional_stream_start",
        fn(Ptr, *const c_char, c_int, *const c_char, *const HeaderArray, bool) -> c_int
    );

    // SAFETY: the objects come from the library and are never destroyed. It copies the strings,
    // and `CALLBACKS` is static.
    unsafe {
        let params = new_params();
        // Report errors instead of ending the process.
        set_check(params, false);
        set_quic(params, true);
        set_options(params, options.as_ptr());
        // Without the hint the first connection to a site would use TCP.
        let hint = new_hint();
        set_host(hint, name.as_ptr());
        set_port(hint, 443);
        set_alternate(hint, 443);
        add_hint(params, hint);
        let engine = new_engine();
        let error = start_engine(engine, params);
        if error != 0 {
            return Err(format!("libcronet does not start: error {error}").into());
        }
        let stream = new_stream(stream_engine(engine), ptr::null_mut(), &CALLBACKS);
        let headers = HeaderArray {
            count: 0,
            capacity: 0,
            headers: ptr::null_mut(),
        };
        let error = start_stream(stream, url.as_ptr(), 0, c"GET".as_ptr(), &headers, true);
        if error != 0 {
            return Err(format!("libcronet does not connect: error {error}").into());
        }
    }
    Ok(())
}
