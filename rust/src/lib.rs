//! eventlogs in Rust: copies this PC's Windows event logs to the NAS, a rolling window for
//! diagnosing a failure after the local logs have moved on (HOMECFG-156). The Go package
//! beside it stays until its last Go user has converted (ATT-92, ATT-52); each part here
//! answers as the Go's does (README.md, Testing).
//!
//! The share holds `<pc>\<log>\<time>_<first>-<last>.tar.xz`, one archive of one `.evtx` per
//! run and log. Those names are the only state: the highest record number there is where
//! the next export starts, so a crash, an outage or a rebuilt PC can neither repeat a record
//! nor skip one the local log still holds.
//!
//! This part is the logic that runs on stand-ins: the logs, their folder names, the PC's
//! name, the launch count and the exporter with its command runner passed in, plus
//! `stay_awake`, which home-sync takes. The other Windows calls (the share's sign-in, the
//! staging folder, running a command, reading process starts) come in a later part.

mod export;
mod launches;

#[cfg(test)]
mod compare;
#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

pub use export::{Behind, Count, ExportResult, Exporter, Gap, Run};
pub use launches::{Ancestry, LAUNCH_LIMIT, Launches, Start, count_launches};

const GB: i64 = 1 << 30;

/// Go's `Log`: one Windows event log, exported, and sized by home-sync when `max_bytes` is
/// set. A log without a size holds far more than an export interval at its default.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Log {
    pub name: String,
    pub max_bytes: i64,
    pub enable: bool,
}

/// Go's `Logs`: the logs an export copies, in its order.
pub fn logs() -> Vec<Log> {
    let log = |name: &str, max_bytes: i64, enable: bool| Log {
        name: name.to_string(),
        max_bytes,
        enable,
    };
    vec![
        log("Security", GB, false),
        log("PowerShellCore/Operational", GB, false),
        log("Microsoft-Windows-PowerShell/Operational", GB, false),
        log("Windows PowerShell", GB, false),
        log("Microsoft-Windows-TaskScheduler/Operational", 0, true),
        log("System", 0, false),
        log("Application", 0, false),
    ]
}

/// Go's `Slug`: a log's folder name, `Windows PowerShell` -> `Windows-PowerShell`.
pub fn slug(log: &str) -> String {
    log.chars()
        .map(|c| match c {
            '/' => '_',
            ' ' => '-',
            c => c,
        })
        .collect()
}

gojson::go_struct! {
    struct Registration as "struct { Name string }" {
        pub name: String = "Name" as "string",
    }
}

/// Go's `PCName`: this PC's house name, the name in `~\.romaine-device.json` that its
/// registration with auth.romaine.life wrote, what home-sync calls the PC and passed as
/// `--pc`. A task that ships in the release's manifest names no PC (AHT-231), and the
/// computer name isn't it (treadmill's is DESKTOP-RRTRPMT), so event-logs reads it here.
pub fn pc_name(home: &str) -> std::io::Result<String> {
    let file = gopath::join(&[home, ".romaine-device.json"]);
    let b = goos::read_file(&file)?;
    let reg: Registration =
        gojson::unmarshal(&b).map_err(|e| std::io::Error::other(format!("{file}: {e}")))?;
    if reg.name.is_empty() {
        return Err(std::io::Error::other(format!("{file} names no PC")));
    }
    Ok(reg.name)
}

/// Go's `StayAwake`: holds off sleep for the calling thread's life, so a PC that woke for a
/// moment finishes the export it started. Like the Go, it reports nothing: a refused call
/// leaves the PC's own sleep timer in charge.
#[cfg(windows)]
pub fn stay_awake() {
    use windows_sys::Win32::System::Power::{
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState,
    };
    // SAFETY: SetThreadExecutionState takes flags only and touches no memory of ours.
    unsafe {
        SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
    }
}
