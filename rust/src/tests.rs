//! The Go package's tests, carried over (launches_test.go, eventlogs_test.go, pc_test.go).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use gotime::Time;

use crate::fake::{self, Shared, minutes, november};
use crate::{Exporter, Launches, Log, Start, count_launches, slug};

// ---- launches_test.go

/// Go's `starts`: process creation records, each {minute, pid, parent pid, parent image},
/// every new process child.exe.
fn starts(records: &[(i64, u64, u64, &str)]) -> Vec<Start> {
    records
        .iter()
        .map(|&(minute, pid, parent, parent_image)| Start {
            at: november().add(minutes(minute)),
            pid,
            parent,
            image: r"C:\x\child.exe".into(),
            parent_image: parent_image.into(),
        })
        .collect()
}

fn start(at: Time, pid: u64, parent: u64, image: &str, parent_image: &str) -> Start {
    Start {
        at,
        pid,
        parent,
        image: image.into(),
        parent_image: parent_image.into(),
    }
}

/// A chain counts against the program that started it, and only an hour's worth counts.
#[test]
fn count_launches_chains() {
    let (owner, sh) = (
        r"C:\Program Files\at-home\strip-owner.exe",
        r"C:\Program Files\Git\usr\bin\sh.exe",
    );
    let mut records = Vec::new();
    let mut pid = 100;
    for minute in 0..90 {
        records.push((minute, pid, 10, owner));
        records.push((minute, pid + 1, pid, sh));
        pid += 2;
    }
    let got = count_launches(starts(&records), 100, &[], None);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        (got[0].program.as_str(), got[0].count),
        ("strip-owner.exe", 120)
    );
    assert_eq!(got[0].from, november().format(gotime::RFC3339));
}

/// Under the limit, or exempt by file name, is not reported.
#[test]
fn count_launches_limit_and_exempt() {
    let claude = r"C:\Users\Nelson\.local\bin\claude.exe";
    let mut records = Vec::new();
    for i in 0..50 {
        records.push((i, 1000 + i as u64, 20, claude));
        records.push((i, 2000 + i as u64, 30, r"C:\quiet.exe"));
    }
    let got = count_launches(starts(&records), 40, &["Claude.exe"], None);
    assert!(
        got.len() == 1 && got[0].program.ends_with("quiet.exe"),
        "{got:?}"
    );
    let got = count_launches(starts(&records), 50, &[], None);
    assert!(got.is_empty(), "{got:?}");
}

/// What a service host starts counts as its own program, its own start included.
#[test]
fn count_launches_hosts_start_programs() {
    let svchost = r"C:\Windows\System32\svchost.exe";
    let mut records = Vec::new();
    for i in 0..30u64 {
        records.push((i as i64, 5000 + 2 * i, 4, svchost));
        records.push((i as i64, 5001 + 2 * i, 5000 + 2 * i, r"C:\x\child.exe"));
    }
    let got = count_launches(starts(&records), 10, &[], None);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((got[0].program.as_str(), got[0].count), ("child.exe", 60));
}

/// A program restarted inside the records keeps its own launches once it has gone on
/// starting processes past resident; a run that ends sooner is a step of its starter.
#[test]
fn count_launches_resident_programs_keep_their_launches() {
    let (home_sync, owner) = (r"C:\at\home-sync.exe", r"C:\at\strip-owner.exe");
    let mut records = vec![
        start(november(), 10, 1, r"C:\git.exe", home_sync),
        start(november(), 11, 1, owner, home_sync),
    ];
    for minute in 1..=30 {
        records.push(start(
            november().add(minutes(minute)),
            100 + minute as u64,
            11,
            r"C:\git.exe",
            owner,
        ));
    }
    let got: HashMap<String, i64> = count_launches(records, 0, &[], None)
        .into_iter()
        .map(|l| (l.program, l.count))
        .collect();
    assert_eq!(got.get("strip-owner.exe"), Some(&30), "{got:?}");
    assert_eq!(got.get("home-sync.exe"), Some(&2), "{got:?}");
}

/// A long-running command inside an exempt program's chain stays exempt.
#[test]
fn count_launches_exempt_chains_stay_exempt() {
    let (claude, bash) = (r"C:\bin\claude.exe", r"C:\Git\bash.exe");
    let mut records = vec![start(november(), 20, 1, bash, claude)];
    for minute in 1..=30 {
        records.push(start(
            november().add(minutes(minute)),
            200 + minute as u64,
            20,
            r"C:\go.exe",
            bash,
        ));
    }
    let got = count_launches(records, 0, &["claude.exe"], None);
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn count_launches_exempt_program_starts_within_records() {
    for program in ["claude.exe", "codex.exe", "forgejo-runner.exe"] {
        for n in [3, 30] {
            let harness = r"C:\at\at-claude.exe";
            let mut records = vec![
                start(november(), 20, 1, &format!(r"C:\bin\{program}"), harness),
                start(november(), 21, 20, r"C:\bin\bash.exe", program),
            ];
            for minute in 1..=n {
                records.push(start(
                    november().add(minutes(minute)),
                    200 + minute as u64,
                    21,
                    r"C:\go.exe",
                    r"C:\bin\bash.exe",
                ));
            }
            // Its starter's other work still counts, including starting the session.
            records.push(start(
                november().add(minutes(1)),
                22,
                1,
                r"C:\tmux.exe",
                harness,
            ));
            let got = count_launches(records, 0, &[program], None);
            assert!(
                got.len() == 1 && got[0].program == "at-claude.exe" && got[0].count == 2,
                "{program}/{n}m: {got:?}"
            );
        }
    }
}

/// A chain whose top started before the records is followed up the log before it is
/// reported, and dropped when an exempt program started it.
#[test]
fn count_launches_looks_up_chains_from_before_the_records() {
    let bash = r"C:\Git\bash.exe";
    let records: Vec<Start> = (0..30)
        .map(|minute| {
            start(
                november().add(minutes(minute)),
                300 + minute as u64,
                30,
                r"C:\go.exe",
                bash,
            )
        })
        .collect();
    let earlier = start(
        november().add(minutes(-120)),
        30,
        3,
        bash,
        r"C:\bin\claude.exe",
    );
    let lookup =
        |pid: u64, before: &Time| (pid == 30 && earlier.at.before(before)).then(|| earlier.clone());
    let got = count_launches(records.clone(), 10, &["claude.exe"], Some(&lookup));
    assert!(got.is_empty(), "{got:?}");
    let gone = |_: u64, _: &Time| None;
    let got = count_launches(records, 10, &["claude.exe"], Some(&gone));
    assert!(got.len() == 1 && got[0].program == "bash.exe", "{got:?}");
}

// ---- pc_test.go

#[test]
fn pc_name_is_the_device_registrations() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().to_str().unwrap();
    assert!(
        crate::pc_name(home).is_err(),
        "an unregistered PC has no name"
    );
    let file = gopath::join(&[home, ".romaine-device.json"]);
    goos::write_file(
        &file,
        br#"{"device_id":"d","name":"treadmill","token_url":"u"}"#,
        0o644,
    )
    .unwrap();
    assert_eq!(crate::pc_name(home).unwrap(), "treadmill");
    goos::write_file(&file, br#"{"device_id":"d"}"#, 0o644).unwrap();
    assert!(
        crate::pc_name(home).is_err(),
        "a registration without a name is no name"
    );
}

// ---- eventlogs_test.go

/// An exporter on the stand-in, with a fresh share and staging folder, its clock a minute
/// on each call from 2026-11-04 12:00, and its trace checked as standard lines.
struct Test {
    x: Exporter,
    f: Shared,
    trace: String,
    _dirs: (tempfile::TempDir, tempfile::TempDir, tempfile::TempDir),
}

impl Drop for Test {
    fn drop(&mut self) {
        // Go's traceChecked: every line the export wrote is a standard line (logline).
        let text = std::fs::read_to_string(&self.trace).unwrap_or_default();
        for line in text.lines() {
            if let Err(e) = logline::parse(line) {
                panic!("trace line {line:?}: {e}");
            }
        }
    }
}

fn exporter(spans: &[(&str, (u64, u64))], logs: &[&str]) -> Test {
    let (share, staging, trace) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let f: Shared = Arc::new(Mutex::new(fake::Logs::default()));
    set_spans(&f, spans);
    let trace_file = gopath::join(&[trace.path().to_str().unwrap(), "trace.log"]);
    let moment = Mutex::new(Time::date(2026, 11, 4, 12, 0, 0, 0, gotime::Zone::Utc));
    let x = Exporter {
        dir: share.path().to_str().unwrap().to_string(),
        staging: staging.path().to_str().unwrap().to_string(),
        keep_bytes: 1 << 40,
        logs: logs
            .iter()
            .map(|l| Log {
                name: l.to_string(),
                ..Log::default()
            })
            .collect(),
        run: fake::runner(&f),
        count: None,
        now: Box::new(move || {
            let mut m = moment.lock().unwrap();
            *m = m.add(minutes(1));
            m.clone()
        }),
        log: Arc::new(logline::Logger::open_file(&trace_file)),
        share: netfs::Fs::new(netfs::Options::default()),
    };
    Test {
        x,
        f,
        trace: trace_file,
        _dirs: (share, staging, trace),
    }
}

fn set_spans(f: &Shared, spans: &[(&str, (u64, u64))]) {
    f.lock().unwrap().spans = spans.iter().map(|(l, s)| (l.to_string(), *s)).collect();
}

fn calls(f: &Shared) -> String {
    f.lock().unwrap().calls.join("\n")
}

fn names(dir: &str) -> Vec<String> {
    let mut found: Vec<String> = gopath::glob(&gopath::join(&[dir, "*"]))
        .unwrap()
        .iter()
        .map(|p| gopath::base(p))
        .collect();
    found.sort();
    found
}

#[test]
fn runs_continue_each_other_without_repeat_or_gap() {
    let t = exporter(&[("Security", (100, 199))], &["Security"]);
    let r = t.x.export();
    assert!(
        r.error.is_empty() && r.exported == 1 && r.gaps.is_empty(),
        "first run: {r:?}"
    );
    set_spans(&t.f, &[("Security", (150, 260))]);
    let r = t.x.export();
    assert!(
        r.error.is_empty() && r.exported == 1 && r.gaps.is_empty(),
        "second run: {r:?}"
    );
    let got = names(&gopath::join(&[&t.x.dir, "Security"])).join(" ");
    for want in ["_100-199.tar.xz", "_200-260.tar.xz"] {
        assert!(got.contains(want), "{want} missing from {got}");
    }
    assert!(
        calls(&t.f).contains("EventRecordID>=200 and EventRecordID<=260"),
        "second export's range: {}",
        calls(&t.f)
    );
    t.f.lock().unwrap().calls.clear();
    let r = t.x.export();
    assert_eq!(r.exported, 0, "nothing new still exported: {r:?}");
}

#[test]
fn rollover_is_reported_as_a_gap() {
    let t = exporter(&[("Security", (1, 10))], &["Security"]);
    t.x.export();
    set_spans(&t.f, &[("Security", (50, 60))]);
    let r = t.x.export();
    assert!(r.gaps.len() == 1 && r.gaps[0].lost == 39, "gap: {r:?}");
    assert!(
        calls(&t.f).contains("EventRecordID>=50 and EventRecordID<=60"),
        "resumes from what's left: {}",
        calls(&t.f)
    );
}

#[test]
fn cleared_log_starts_over_without_claiming_a_gap() {
    let t = exporter(&[("Security", (1, 1000))], &["Security"]);
    t.x.export();
    set_spans(&t.f, &[("Security", (1, 5))]);
    let r = t.x.export();
    assert!(r.gaps.is_empty() && r.exported == 1, "cleared log: {r:?}");
    set_spans(&t.f, &[("Security", (1, 8))]);
    t.x.export();
    assert!(
        calls(&t.f).contains("EventRecordID>=6 and EventRecordID<=8"),
        "the newest archive leads after a restart, not the highest number: {}",
        calls(&t.f)
    );
}

#[test]
fn a_share_that_falls_behind_the_log_is_reported() {
    let t = exporter(&[("System", (100, 199))], &["System"]);
    t.f.lock().unwrap().short.insert("System".into(), 50);
    let r = t.x.export();
    assert!(
        r.error.is_empty() && r.behind.is_empty(),
        "a first run has no earlier export to have caught up to: {r:?}"
    );
    let r = t.x.export();
    let since = november().add(minutes(150)).format(gotime::RFC3339);
    assert!(
        r.behind.len() == 1 && r.behind[0].log == "System" && r.behind[0].since == since,
        "behind from record 150: {r:?}"
    );
    t.f.lock().unwrap().short.clear();
    let r = t.x.export();
    assert!(r.exported == 1 && r.behind.is_empty(), "caught up: {r:?}");
}

#[test]
fn records_written_since_the_previous_export_are_not_behind() {
    let mut t = exporter(&[("System", (100, 199))], &["System"]);
    t.f.lock().unwrap().short.insert("System".into(), 50);
    t.x.now = Box::new(|| november().add(minutes(120)));
    t.x.export();
    let r = t.x.export();
    assert!(
        r.behind.is_empty(),
        "records 150-199 were written after the export at minute 120: {r:?}"
    );
}

#[test]
fn empty_log_exports_nothing() {
    let log = "Microsoft-Windows-TaskScheduler/Operational";
    let t = exporter(&[(log, (0, 0))], &[log]);
    let r = t.x.export();
    assert!(r.exported == 0 && r.error.is_empty(), "{r:?}");
}

#[test]
fn one_log_failing_does_not_stop_the_rest() {
    let t = exporter(
        &[("Security", (1, 5)), ("System", (1, 5))],
        &["Security", "System"],
    );
    t.f.lock().unwrap().fail = "Security".into();
    let r = t.x.export();
    assert!(r.exported == 1 && r.error.contains("Security"), "{r:?}");
    t.f.lock().unwrap().fail.clear();
    let r = t.x.export();
    assert!(r.exported == 1 && r.error.is_empty(), "retry: {r:?}");
    assert!(
        calls(&t.f).contains("EventRecordID>=1 and EventRecordID<=5"),
        "the failed log's records were skipped"
    );
}

#[test]
fn prune_drops_oldest_across_logs_but_never_a_logs_newest() {
    let mut t = exporter(&[], &[]);
    for p in [
        r"Security\20261101T000000Z_1-10.tar.xz",
        r"Security\20261103T000000Z_11-20.tar.xz",
        r"System\20261102T000000Z_1-5.tar.xz",
        r"System\20261104T000000Z_6-9.tar.xz",
        r"Application\20260101T000000Z_1-3.tar.xz",
        r"Security\20261104T000000Z_21-30.tar.xz.partial",
    ] {
        let file = gopath::join(&[&t.x.dir, &gopath::from_slash(&p.replace('\\', "/"))]);
        goos::mkdir_all(&gopath::dir(&file), 0o755).unwrap();
        goos::write_file(&file, &[0; 100], 0o600).unwrap();
    }
    t.x.keep_bytes = 300;
    let r = t.x.export();
    assert!(
        r.error.is_empty() && r.pruned == 2,
        "removed {} ({})",
        r.pruned,
        r.error
    );
    let dir = |l: &str| names(&gopath::join(&[&t.x.dir, l])).join(" ");
    assert_eq!(dir("Security"), "20261103T000000Z_11-20.tar.xz");
    assert_eq!(dir("System"), "20261104T000000Z_6-9.tar.xz");
    assert_eq!(
        dir("Application"),
        "20260101T000000Z_1-3.tar.xz",
        "a log's only archive holds its place, however old"
    );
}

#[test]
fn slugs() {
    for (input, want) in [
        ("Security", "Security"),
        ("Windows PowerShell", "Windows-PowerShell"),
        ("PowerShellCore/Operational", "PowerShellCore_Operational"),
    ] {
        assert_eq!(slug(input), want, "{input}");
    }
}

/// The Security export, and only it, is counted for programs launching too much, and a
/// count that fails is the run's error.
#[test]
fn security_export_is_counted_for_launches() {
    let mut t = exporter(
        &[("Security", (1, 10)), ("System", (1, 10))],
        &["Security", "System"],
    );
    let counted = Arc::new(Mutex::new(Vec::<String>::new()));
    let c = counted.clone();
    t.x.count = Some(Box::new(move |evtx: &str| {
        c.lock().unwrap().push(gopath::base(evtx));
        if let Err(e) = goos::stat(evtx) {
            panic!("counted {evtx} after it was removed: {e}");
        }
        Ok(vec![Launches {
            program: r"C:\x\busy.exe".into(),
            count: 5000,
            from: String::new(),
        }])
    }));
    let r = t.x.export();
    assert!(
        counted.lock().unwrap().len() == 1 && r.launches.len() == 1 && r.launches[0].count == 5000,
        "counted {:?}, result {r:?}",
        counted.lock().unwrap()
    );
    set_spans(&t.f, &[("Security", (1, 20)), ("System", (1, 10))]);
    t.x.count = Some(Box::new(|_: &str| {
        Err(std::io::Error::other("wevtutil failed"))
    }));
    let r = t.x.export();
    assert!(
        r.error.contains("counting process starts"),
        "a failed count left no error: {r:?}"
    );
}
