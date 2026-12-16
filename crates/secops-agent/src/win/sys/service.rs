//! The Windows service: install and uninstall through the Service Control
//! Manager, and the dispatcher that runs the agent as `airgap-agent`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use anyhow::Context;
use windows::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, NO_ERROR};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART,
    SC_HANDLE, SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
};
use windows::core::{PCWSTR, PWSTR};

use super::wide;
use crate::win::SERVICE_NAME;

struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: owned handle, closed once.
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn scm() -> anyhow::Result<Sc> {
    // SAFETY: plain call; the handle is closed on drop.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) }
        .map(Sc)
        .context("opening the Service Control Manager (run as Administrator)")
}

/// Creates the service for `exe` with `config`, set to start at boot and to
/// restart after a crash, and starts it.
pub fn install(exe: &std::path::Path, config: &std::path::Path) -> anyhow::Result<()> {
    let m = scm()?;
    let name = wide(SERVICE_NAME);
    let display = wide("airgap-secops agent");
    let bin = wide(&format!(
        "\"{}\" --config \"{}\" service",
        exe.display(),
        config.display()
    ));
    // SAFETY: the wide buffers outlive the calls; handles are closed on drop.
    unsafe {
        let svc = CreateServiceW(
            m.0,
            PCWSTR(name.as_ptr()),
            PCWSTR(display.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(bin.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
        .context("creating the service")?;
        let svc = Sc(svc);
        let mut text = wide(
            "Sends this host's security telemetry to the airgap-secops SOC server and carries out its response actions.",
        );
        let desc = SERVICE_DESCRIPTIONW {
            lpDescription: PWSTR(text.as_mut_ptr()),
        };
        let _ = ChangeServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_DESCRIPTION,
            Some((&raw const desc).cast()),
        );
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 30_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 60_000,
            },
        ];
        let failure = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: PWSTR::null(),
            lpCommand: PWSTR::null(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        let _ = ChangeServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some((&raw const failure).cast()),
        );
        StartServiceW(svc.0, None).context("starting the service")?;
    }
    Ok(())
}

/// Stops and deletes the service. A service that is not there is fine.
pub fn uninstall() -> anyhow::Result<bool> {
    let m = scm()?;
    let name = wide(SERVICE_NAME);
    // SAFETY: as in install.
    unsafe {
        let svc = match OpenServiceW(m.0, PCWSTR(name.as_ptr()), SERVICE_ALL_ACCESS) {
            Ok(s) => Sc(s),
            Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => return Ok(false),
            Err(e) => return Err(e).context("opening the service"),
        };
        let mut st = SERVICE_STATUS::default();
        let _ = ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st);
        DeleteService(svc.0).context("deleting the service")?;
    }
    Ok(true)
}

/// How the service was asked to stop: `true` for a system shutdown.
pub static SHUTDOWN: AtomicBool = AtomicBool::new(false);

type Body = Box<dyn Fn(Arc<tokio::sync::Notify>) -> anyhow::Result<()> + Send + Sync>;

static BODY: OnceLock<Body> = OnceLock::new();
static STOP: OnceLock<Arc<tokio::sync::Notify>> = OnceLock::new();
static STATUS: AtomicUsize = AtomicUsize::new(0);

fn set_state(state: SERVICE_STATUS_CURRENT_STATE, exit: u32, wait_ms: u32) {
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_ms,
    };
    let h = SERVICE_STATUS_HANDLE(STATUS.load(Ordering::SeqCst) as *mut _);
    // SAFETY: the handle came from RegisterServiceCtrlHandlerExW and needs no closing.
    unsafe {
        let _ = SetServiceStatus(h, &st);
    }
}

unsafe extern "system" fn handler(
    control: u32,
    _t: u32,
    _d: *mut core::ffi::c_void,
    _c: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            SHUTDOWN.store(control == SERVICE_CONTROL_SHUTDOWN, Ordering::SeqCst);
            set_state(SERVICE_STOP_PENDING, 0, 15_000);
            if let Some(n) = STOP.get() {
                n.notify_one();
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name = wide(SERVICE_NAME);
    // SAFETY: the name outlives the call; the handler is a static function.
    let Ok(h) =
        (unsafe { RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(handler), None) })
    else {
        return;
    };
    STATUS.store(h.0 as usize, Ordering::SeqCst);
    set_state(SERVICE_START_PENDING, 0, 10_000);
    let stop = STOP
        .get_or_init(|| Arc::new(tokio::sync::Notify::new()))
        .clone();
    set_state(SERVICE_RUNNING, 0, 0);
    let code = match BODY.get().map(|b| b(stop)) {
        Some(Ok(())) => 0,
        Some(Err(e)) => {
            tracing::error!(error = %format!("{e:#}"), "the agent stopped with an error");
            1066 // ERROR_SERVICE_SPECIFIC_ERROR
        }
        None => 1066,
    };
    set_state(SERVICE_STOPPED, code, 0);
}

/// Hands the process to the Service Control Manager, which calls `body`
/// with a notifier that fires when the service is asked to stop.
pub fn run_dispatcher(body: Body) -> anyhow::Result<()> {
    let _ = BODY.set(body);
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR::null(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: the table and its names outlive the dispatcher, which returns when the service stops.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .context("starting the service dispatcher (the `service` command is for the Service Control Manager; use `run` in a console)")
}
