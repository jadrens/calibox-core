//! Windows Service Control Manager (SCM) integration (`--service` and `--service-restart`).

use std::{
    ffi::c_void,
    os::windows::ffi::OsStrExt,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context, Result, ensure};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, NO_ERROR},
    System::{
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, RegisterServiceCtrlHandlerExW,
            SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_ACCEPT_PARAMCHANGE, SERVICE_ACCEPT_SHUTDOWN,
            SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PARAMCHANGE,
            SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START,
            SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
            SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
            StartServiceCtrlDispatcherW, StartServiceW,
        },
        Threading::{OpenProcess, WaitForSingleObject},
    },
};

const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;

const RESTART_WAIT_TIMEOUT_MS: u32 = 15_000;

/// Tracks SCM status transitions cleanly (also unit-testable outside SCM).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScmState {
    StartPending,
    Running,
    StopPending,
    Stopped,
}

impl ScmState {
    pub const fn to_status(self, win32_exit_code: u32, check_point: u32) -> SERVICE_STATUS {
        let (state, accepted, wait_hint) = match self {
            Self::StartPending => (SERVICE_START_PENDING, 0, 10_000),
            Self::Running => (
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PARAMCHANGE,
                0,
            ),
            Self::StopPending => (SERVICE_STOP_PENDING, 0, 10_000),
            Self::Stopped => (SERVICE_STOPPED, 0, 0),
        };
        SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: win32_exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: check_point,
            dwWaitHint: wait_hint,
        }
    }
}

struct ServiceRuntime {
    name: String,
    status_handle: usize,
    stop_cb: Option<Arc<dyn Fn() + Send + Sync>>,
    reload_cb: Option<Arc<dyn Fn() + Send + Sync>>,
    body: Option<Box<dyn FnOnce() -> Result<()> + Send>>,
    exit_error: Option<String>,
}

static SERVICE_ACTIVE: AtomicBool = AtomicBool::new(false);

fn runtime() -> &'static Mutex<Option<ServiceRuntime>> {
    static RT: OnceLock<Mutex<Option<ServiceRuntime>>> = OnceLock::new();
    RT.get_or_init(Default::default)
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn is_service_mode() -> bool {
    SERVICE_ACTIVE.load(Ordering::Acquire)
}

pub fn active_service_name() -> Option<String> {
    if !is_service_mode() {
        return None;
    }
    runtime()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|rt| rt.name.clone()))
}

pub fn set_control_callbacks(
    on_stop: Arc<dyn Fn() + Send + Sync>,
    on_reload: Arc<dyn Fn() + Send + Sync>,
) {
    if let Ok(mut guard) = runtime().lock()
        && let Some(rt) = guard.as_mut()
    {
        rt.stop_cb = Some(on_stop);
        rt.reload_cb = Some(on_reload);
    }
}

fn report_state(state: ScmState, exit_code: u32, check_point: u32) {
    let handle = runtime()
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref()
                .map(|rt| rt.status_handle as SERVICE_STATUS_HANDLE)
        })
        .unwrap_or(std::ptr::null_mut());
    if handle.is_null() {
        return;
    }
    let status = state.to_status(exit_code, check_point);
    // SAFETY: `handle` was returned by RegisterServiceCtrlHandlerExW.
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

pub fn notify_ready() {
    if is_service_mode() {
        report_state(ScmState::Running, NO_ERROR, 0);
    }
}

pub fn notify_reloading() {
    if is_service_mode() {
        report_state(ScmState::Running, NO_ERROR, 0);
    }
}

pub fn notify_stopping() {
    if is_service_mode() {
        report_state(ScmState::StopPending, NO_ERROR, 1);
    }
}

unsafe extern "system" fn control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_state(ScmState::StopPending, NO_ERROR, 1);
            let cb = runtime()
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(|rt| rt.stop_cb.clone()));
            if let Some(cb) = cb {
                cb();
            }
            NO_ERROR
        }
        SERVICE_CONTROL_PARAMCHANGE => {
            let cb = runtime()
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(|rt| rt.reload_cb.clone()));
            if let Some(cb) = cb {
                cb();
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_SUCCESS,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let Some(name) = runtime()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|rt| rt.name.clone()))
    else {
        return;
    };
    let wname = to_wide_nul(&name);
    // SAFETY: `wname` is NUL-terminated UTF-16 and `control_handler` matches LPHANDLER_FUNCTION_EX.
    let status_handle = unsafe {
        RegisterServiceCtrlHandlerExW(wname.as_ptr(), Some(control_handler), std::ptr::null())
    };
    if status_handle.is_null() {
        return;
    }
    let body = {
        let mut guard = match runtime().lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if let Some(rt) = guard.as_mut() {
            rt.status_handle = status_handle as usize;
            rt.body.take()
        } else {
            None
        }
    };
    report_state(ScmState::StartPending, NO_ERROR, 1);
    let result = match body {
        Some(f) => f(),
        None => Ok(()),
    };
    let exit_code = match result {
        Ok(()) => NO_ERROR,
        Err(err) => {
            if let Ok(mut guard) = runtime().lock()
                && let Some(rt) = guard.as_mut()
            {
                rt.exit_error = Some(format!("{err:#}"));
            }
            1
        }
    };
    report_state(ScmState::Stopped, exit_code, 0);
}

/// Dispatch the current process under Windows Service Control Manager (SCM).
pub fn run_service(
    service_name: &str,
    body: impl FnOnce() -> Result<()> + Send + 'static,
) -> Result<()> {
    ensure!(
        !service_name.trim().is_empty(),
        "empty Windows service name"
    );
    *runtime().lock().unwrap_or_else(|e| e.into_inner()) = Some(ServiceRuntime {
        name: service_name.to_owned(),
        status_handle: 0,
        stop_cb: None,
        reload_cb: None,
        body: Some(Box::new(body)),
        exit_error: None,
    });
    SERVICE_ACTIVE.store(true, Ordering::Release);

    let mut wname = to_wide_nul(service_name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: wname.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: `table` is null-terminated and lives until StartServiceCtrlDispatcherW returns.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    SERVICE_ACTIVE.store(false, Ordering::Release);
    let err_msg = runtime()
        .lock()
        .ok()
        .and_then(|mut g| g.take().and_then(|rt| rt.exit_error));
    if ok == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("StartServiceCtrlDispatcherW({service_name}) failed"));
    }
    if let Some(msg) = err_msg {
        anyhow::bail!("{msg}");
    }
    Ok(())
}

struct ScHandle(SC_HANDLE);
impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

struct ProcHandle(HANDLE);
impl Drop for ProcHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Wait for `wait_pid` to exit and then ask SCM to start `service_name`.
pub fn restart_service(service_name: &str, wait_pid: u32) -> Result<()> {
    if wait_pid != 0 {
        // SAFETY: Wait for the outgoing service process to exit so the new binary can start cleanly.
        let proc_h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, wait_pid) };
        if !proc_h.is_null() {
            let guard = ProcHandle(proc_h);
            unsafe {
                let _ = WaitForSingleObject(guard.0, RESTART_WAIT_TIMEOUT_MS);
            }
        }
    }
    let scm_raw = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm_raw.is_null() {
        return Err(std::io::Error::last_os_error()).context("OpenSCManagerW failed");
    }
    let scm = ScHandle(scm_raw);
    let wname = to_wide_nul(service_name);
    let svc_raw = unsafe { OpenServiceW(scm.0, wname.as_ptr(), SERVICE_START) };
    if svc_raw.is_null() {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("OpenServiceW({service_name}) failed"));
    }
    let svc = ScHandle(svc_raw);
    let ok = unsafe { StartServiceW(svc.0, 0, std::ptr::null()) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("StartServiceW({service_name}) failed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_state_transitions_expose_expected_controls() {
        let start = ScmState::StartPending.to_status(0, 1);
        assert_eq!(start.dwCurrentState, SERVICE_START_PENDING);
        assert_eq!(start.dwControlsAccepted, 0);

        let running = ScmState::Running.to_status(0, 0);
        assert_eq!(running.dwCurrentState, SERVICE_RUNNING);
        assert_ne!(running.dwControlsAccepted & SERVICE_ACCEPT_STOP, 0);
        assert_ne!(running.dwControlsAccepted & SERVICE_ACCEPT_SHUTDOWN, 0);
        assert_ne!(running.dwControlsAccepted & SERVICE_ACCEPT_PARAMCHANGE, 0);

        let stopping = ScmState::StopPending.to_status(0, 1);
        assert_eq!(stopping.dwCurrentState, SERVICE_STOP_PENDING);

        let stopped = ScmState::Stopped.to_status(0, 0);
        assert_eq!(stopped.dwCurrentState, SERVICE_STOPPED);
        assert_eq!(stopped.dwControlsAccepted, 0);
    }
}
