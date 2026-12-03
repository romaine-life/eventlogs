//! A stand-in for wevtutil and tar, as the Go tests' fakeLogs and the comparison's cmpLogs
//! (eventlogs_test.go, compare_test.go): `spans` is each log's oldest and newest record,
//! record n was written n minutes into November, and an export's archive holds the query
//! it was exported with. `short` makes a log's newest-first read land that many records
//! early; `fail` fails a log's export; `garbage` is what every read of a log answers instead
//! of a record; `tar_dir` makes tar leave a folder where the archive should be.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

use gotime::{Duration, Time, Zone};

#[derive(Default)]
pub(crate) struct Logs {
    pub root: String,
    pub spans: HashMap<String, (u64, u64)>,
    pub short: HashMap<String, u64>,
    pub fail: String,
    pub garbage: HashMap<String, String>,
    pub tar_dir: bool,
    pub calls: Vec<String>,
}

pub(crate) fn november() -> Time {
    Time::date(2026, 11, 1, 0, 0, 0, 0, Zone::Utc)
}

pub(crate) fn minutes(n: i64) -> Duration {
    Duration(n * Duration::MINUTE.0)
}

pub(crate) fn event(id: u64) -> String {
    let at = november()
        .add(minutes(id as i64))
        .format("2006-01-02T15:04:05.0000000Z");
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><TimeCreated SystemTime='{at}'/><EventRecordID>{id}</EventRecordID></System></Event>\r\n"
    )
}

impl Logs {
    fn run(&mut self, name: &str, args: &[&str]) -> io::Result<String> {
        let exe = gopath::base(name);
        let line = format!("{exe} {}", args.join(" "));
        self.calls.push(if self.root.is_empty() {
            line
        } else {
            line.replace(&self.root, "<root>")
        });
        let fail = |text: String| Err(io::Error::other(text));
        match (exe.as_str(), args.first().copied()) {
            ("wevtutil.exe", Some("qe")) => {
                if let Some(g) = self.garbage.get(args[1]) {
                    return Ok(g.clone());
                }
                let s = self.spans.get(args[1]).copied().unwrap_or_default();
                if s.1 == 0 {
                    return Ok(String::new());
                }
                let query = args[2].strip_prefix("/q:").unwrap_or(args[2]);
                if query == "*" && args[4] == "/rd:true" {
                    let short = self.short.get(args[1]).copied().unwrap_or(0);
                    return Ok(event(s.1 - short));
                }
                if query == "*" {
                    return Ok(event(s.0));
                }
                let Some(after) = query
                    .strip_prefix("*[System[EventRecordID>")
                    .and_then(|q| q.strip_suffix("]]"))
                    .and_then(|n| n.parse::<u64>().ok())
                else {
                    return fail(format!("unexpected query {query}"));
                };
                if after >= s.1 {
                    return Ok(String::new());
                }
                Ok(event((after + 1).max(s.0)))
            }
            ("wevtutil.exe", Some("epl")) => {
                if args[1] == self.fail {
                    return fail("export failed".into());
                }
                goos::write_file(args[2], args[3].as_bytes(), 0o600).map(|()| String::new())
            }
            ("tar.exe", _) => {
                if self.tar_dir {
                    return goos::mkdir(args[1], 0o755).map(|()| String::new());
                }
                let b = goos::read_file(&gopath::join(&[args[3], args[4]]))?;
                goos::write_file(args[1], &b, 0o600).map(|()| String::new())
            }
            _ => fail(format!("unexpected command {name} {args:?}")),
        }
    }
}

/// The stand-in's state, shared with the runner it gives an exporter.
pub(crate) type Shared = Arc<Mutex<Logs>>;

pub(crate) fn runner(logs: &Shared) -> crate::Run {
    let logs = logs.clone();
    Box::new(move |name, args| logs.lock().unwrap().run(name, args))
}
