//! What the service has to say, in the Application log of Windows. It has no
//! console, and that is where an administrator looks.

use std::sync::OnceLock;

use windows_sys::Win32::System::EventLog::{
    RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE,
    EVENTLOG_WARNING_TYPE, REPORT_EVENT_TYPE,
};

use super::wide;

/// The name it is said under. Installing the helper tells Windows of it.
const SOURCE: &str = "ISEKAI Companion";

pub fn info(what: &str) {
    write(EVENTLOG_INFORMATION_TYPE, what);
}

pub fn warning(what: &str) {
    write(EVENTLOG_WARNING_TYPE, what);
}

pub fn error(what: &str) {
    write(EVENTLOG_ERROR_TYPE, what);
}

fn write(kind: REPORT_EVENT_TYPE, what: &str) {
    /// The log, as a number, since a pointer may not be shared.
    static LOG: OnceLock<usize> = OnceLock::new();
    let log = *LOG.get_or_init(|| {
        // SAFETY: the name ends in zero.
        unsafe { RegisterEventSourceW(std::ptr::null(), wide(SOURCE).as_ptr()) as usize }
    });
    if log == 0 {
        return;
    }
    // Some of it comes from whoever asked, and an entry has its limits.
    let what: String = what.chars().take(8000).collect();
    let what = wide(&what);
    // SAFETY: the log is open for as long as this process runs, and there is
    // one string, which ends in zero. Event 1 is "%1" in the messages that the
    // source is installed with.
    unsafe {
        ReportEventW(
            log as _,
            kind,
            0,
            1,
            std::ptr::null_mut(),
            1,
            0,
            &what.as_ptr(),
            std::ptr::null(),
        )
    };
}
