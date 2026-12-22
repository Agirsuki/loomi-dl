/// Windows `CREATE_NO_WINDOW` creation flag preventing console flashes when spawning FFmpeg.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Process-lifetime Job Object guard ensuring child processes (e.g. FFmpeg) are terminated
/// automatically if the parent `loomi-dl` process exits or crashes on Windows.
pub struct JobObjectGuard {
    #[cfg(windows)]
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for JobObjectGuard {}
#[cfg(windows)]
unsafe impl Sync for JobObjectGuard {}

impl JobObjectGuard {
    pub fn new() -> Option<Self> {
        #[cfg(windows)]
        {
            use windows::Win32::System::JobObjects::{
                CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                SetInformationJobObject,
            };
            unsafe {
                let handle = CreateJobObjectW(None, None).ok()?;
                let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
                .is_ok();
                if !ok {
                    let _ = windows::Win32::Foundation::CloseHandle(handle);
                    return None;
                }
                Some(Self { handle })
            }
        }
        #[cfg(not(windows))]
        {
            Some(Self {})
        }
    }

    /// Assigns a running child process by PID to this Job Object.
    pub fn assign_pid(&self, pid: u32) {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::CloseHandle;
            use windows::Win32::System::JobObjects::AssignProcessToJobObject;
            use windows::Win32::System::Threading::{
                OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
            };
            unsafe {
                if let Ok(proc_handle) =
                    OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid)
                {
                    let _ = AssignProcessToJobObject(self.handle, proc_handle);
                    let _ = CloseHandle(proc_handle);
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = pid;
        }
    }
}

impl Default for JobObjectGuard {
    fn default() -> Self {
        Self::new().unwrap_or(Self {
            #[cfg(windows)]
            handle: windows::Win32::Foundation::HANDLE::default(),
        })
    }
}

impl Drop for JobObjectGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            if !self.handle.is_invalid() {
                let _ = windows::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

/// Configures a `tokio::process::Command` to suppress console windows on Windows.
pub fn configure_no_window(cmd: &mut tokio::process::Command) {
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}
