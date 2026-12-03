//! The crate against the Go package: `go test -run '^TestCompare$' .` (compare_test.go)
//! writes Go's answers to `$CMP_DIR/go-eventlogs.json`, and this replays each and prints
//! every difference. Without `CMP_DIR` it does nothing. README.md, Testing.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::Value;

use gotime::{Time, Zone};

use crate::fake::{self, Shared, minutes};
use crate::{ExportResult, Exporter, Launches, Log, Start, count_launches, logs, pc_name, slug};

fn s(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

fn start(v: &Value) -> Start {
    let at = v["at"].as_i64().unwrap();
    Start {
        at: Time::unix(at.div_euclid(1_000_000_000), at.rem_euclid(1_000_000_000)),
        pid: v["pid"].as_u64().unwrap(),
        parent: v["parent"].as_u64().unwrap(),
        image: s(&v["image"]),
        parent_image: s(&v["parentImage"]),
    }
}

/// Differences found, by kind, with the first few of each printed.
#[derive(Default)]
struct Tally {
    counts: BTreeMap<&'static str, (usize, usize)>,
}

impl Tally {
    fn check(&mut self, kind: &'static str, what: &str, go: &str, rust: &str) {
        let e = self.counts.entry(kind).or_default();
        e.0 += 1;
        if go != rust {
            e.1 += 1;
            if e.1 <= 5 {
                println!("DIFF {kind} {what}\n  go:   {go}\n  rust: {rust}");
            }
        }
    }
}

#[test]
fn every_answer_is_gos() {
    let Some(dir) = std::env::var_os("CMP_DIR") else {
        println!("CMP_DIR not set");
        return;
    };
    let text = std::fs::read_to_string(Path::new(&dir).join("go-eventlogs.json")).unwrap();
    let go: Value = serde_json::from_str(&text).unwrap();
    let mut t = Tally::default();

    for (i, c) in go["launches"].as_array().unwrap().iter().enumerate() {
        let starts: Vec<Start> = c["starts"]
            .as_array()
            .map_or(Vec::new(), |a| a.iter().map(start).collect());
        let exempt: Vec<String> = c["exempt"]
            .as_array()
            .map_or(Vec::new(), |a| a.iter().map(s).collect());
        let exempt: Vec<&str> = exempt.iter().map(String::as_str).collect();
        let table: Option<Vec<Start>> = c["lookup"]
            .as_array()
            .map(|a| a.iter().map(start).collect());
        let lookup = |pid: u64, before: &Time| {
            // Go's map keeps the last start of a PID.
            let s = table.as_ref()?.iter().rev().find(|s| s.pid == pid)?;
            s.at.before(before).then(|| s.clone())
        };
        let out = count_launches(
            starts,
            c["limit"].as_i64().unwrap(),
            &exempt,
            table.as_ref().map(|_| &lookup as crate::Ancestry<'_>),
        );
        let want: Vec<Launches> =
            gojson::unmarshal(c["out"].to_string().as_bytes()).unwrap_or_default();
        t.check(
            "count_launches",
            &format!("case {i}"),
            &format!("{want:?}"),
            &format!("{out:?}"),
        );
    }

    for c in go["pcNames"].as_array().unwrap() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().to_str().unwrap();
        if let Some(text) = c["text"].as_str() {
            goos::write_file(
                &gopath::join(&[home, ".romaine-device.json"]),
                text.as_bytes(),
                0o644,
            )
            .unwrap();
        }
        let out = match pc_name(home) {
            Ok(name) => name,
            Err(e) => format!("error: {}", goos::text(&e).replace(home, "<home>")),
        };
        t.check("pc_name", &c["text"].to_string(), &s(&c["out"]), &out);
    }

    for c in go["slugs"].as_array().unwrap() {
        t.check("slug", &c[0].to_string(), &s(&c[1]), &slug(&s(&c[0])));
    }
    let want: Vec<(String, i64, bool)> = go["logs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            (
                s(&l["Name"]),
                l["MaxBytes"].as_i64().unwrap(),
                l["Enable"].as_bool().unwrap(),
            )
        })
        .collect();
    let got: Vec<(String, i64, bool)> = logs()
        .into_iter()
        .map(|l| (l.name, l.max_bytes, l.enable))
        .collect();
    t.check("logs", "Logs", &format!("{want:?}"), &format!("{got:?}"));

    for (i, sc) in go["scenarios"].as_array().unwrap().iter().enumerate() {
        scenario(&mut t, i, sc);
    }

    let mut total = (0, 0);
    for (kind, (n, d)) in &t.counts {
        println!("{kind}: {n} cases, {d} differences");
        total = (total.0 + n, total.1 + d);
    }
    println!("all: {} cases, {} differences", total.0, total.1);
    assert_eq!(total.1, 0, "differences from Go");
}

/// A listing as the recorder's: each entry by its slash path, a folder with a trailing
/// slash, a file with its size, sorted.
fn listing(dir: &str) -> String {
    fn walk(dir: &Path, rel: &str, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                out.push(format!("{rel}/"));
                walk(&e.path(), &rel, out);
            } else {
                out.push(format!("{rel}={}", m.len()));
            }
        }
    }
    let mut out = Vec::new();
    walk(Path::new(dir), "", &mut out);
    out.sort();
    out.join(" ")
}

/// A trace line past its time and PID.
fn trace_rest(line: &str) -> &str {
    line.split_once(" pid=")
        .and_then(|(_, after)| after.split_once(' '))
        .map_or(line, |(_, rest)| rest)
}

fn scenario(t: &mut Tally, i: usize, sc: &Value) {
    let root_dir = tempfile::tempdir().unwrap();
    let root = root_dir.path().to_str().unwrap().to_string();
    for f in sc["setup"].as_array().into_iter().flatten() {
        let p = gopath::join(&[&root, "share", &gopath::from_slash(&s(&f["path"]))]);
        if f["dir"].as_bool() == Some(true) {
            goos::mkdir_all(&p, 0o755).unwrap();
            continue;
        }
        goos::mkdir_all(&gopath::dir(&p), 0o755).unwrap();
        let size = f["size"].as_u64().unwrap() as usize;
        goos::write_file(&p, &vec![0; size], 0o644).unwrap();
    }
    let staging = gopath::join(&[&root, "staging"]);
    goos::mkdir_all(&staging, 0o755).unwrap();
    let trace = gopath::join(&[&root, "trace.log"]);
    let f: Shared = Arc::new(Mutex::new(fake::Logs {
        root: root.clone(),
        ..fake::Logs::default()
    }));
    let step = sc["step"].as_i64().unwrap();
    let moment = Mutex::new(Time::date(2026, 11, 4, 12, 0, 0, 0, Zone::Utc));
    let mut x = Exporter {
        dir: gopath::join(&[&root, "share", "pc"]),
        staging: staging.clone(),
        keep_bytes: 0,
        logs: sc["logs"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|l| Log {
                name: s(l),
                ..Log::default()
            })
            .collect(),
        run: fake::runner(&f),
        count: None,
        now: Box::new(move || {
            let mut m = moment.lock().unwrap();
            *m = m.add(minutes(step));
            m.clone()
        }),
        log: Arc::new(logline::Logger::open_file(&trace)),
        share: netfs::Fs::new(netfs::Options::default()),
    };
    let mut seen = 0;
    for (n, run) in sc["runs"].as_array().unwrap().iter().enumerate() {
        {
            let mut g = f.lock().unwrap();
            let map = |v: &Value| -> serde_json::Map<String, Value> {
                v.as_object().cloned().unwrap_or_default()
            };
            g.spans = map(&run["spans"])
                .into_iter()
                .map(|(k, v)| (k, (v[0].as_u64().unwrap(), v[1].as_u64().unwrap())))
                .collect();
            g.short = map(&run["short"])
                .into_iter()
                .map(|(k, v)| (k, v.as_u64().unwrap()))
                .collect();
            g.fail = s(&run["fail"]);
            g.garbage = map(&run["garbage"])
                .into_iter()
                .map(|(k, v)| (k, s(&v)))
                .collect();
            g.tar_dir = run["tarDir"].as_bool() == Some(true);
            g.calls.clear();
        }
        x.keep_bytes = run["keepBytes"].as_i64().unwrap();
        x.count = match run["count"].as_str() {
            Some("ok") => Some(Box::new(|evtx: &str| {
                let b = goos::read_file(evtx)?;
                Ok(vec![Launches {
                    program: "busy.exe".into(),
                    count: b.len() as i64,
                    from: "2026-11-01T00:00:00Z".into(),
                }])
            })),
            Some("error") => Some(Box::new(|_: &str| Err(std::io::Error::other("no starts")))),
            _ => None,
        };
        let r = x.export();
        let what = format!("scenario {i} run {n}");
        let json = String::from_utf8(gojson::marshal(&r).unwrap()).unwrap();
        let json = json.replace(&root.replace('\\', r"\\"), "<root>");
        t.check("export result", &what, &s(&run["result"]), &json);
        // Go's JSON read back and written again, as event-logs keeps a run's result. The
        // recorder put <root> in after Go wrote it, so written again it is escaped.
        let back = gojson::unmarshal::<ExportResult>(s(&run["result"]).as_bytes())
            .map(|r| String::from_utf8(gojson::marshal(&r).unwrap()).unwrap());
        t.check(
            "result read back",
            &what,
            &s(&run["result"]).replace("<root>", r"\u003croot\u003e"),
            &back.unwrap_or_else(|e| e.to_string()),
        );
        let text = std::fs::read_to_string(&trace).unwrap_or_default();
        let lines: Vec<&str> = text[seen..].lines().map(trace_rest).collect();
        seen = text.len();
        let want: Vec<String> = run["trace"].as_array().unwrap().iter().map(s).collect();
        t.check(
            "export trace",
            &what,
            &format!("{want:?}"),
            &format!("{lines:?}"),
        );
        let want: Vec<String> = run["calls"]
            .as_array()
            .into_iter()
            .flatten()
            .map(s)
            .collect();
        t.check(
            "export calls",
            &what,
            &format!("{want:?}"),
            &format!("{:?}", f.lock().unwrap().calls),
        );
        t.check(
            "export share",
            &what,
            &s(&run["share"]),
            &listing(&gopath::join(&[&root, "share"])),
        );
        t.check(
            "export staging",
            &what,
            &s(&run["staging"]),
            &listing(&staging),
        );
    }
}
