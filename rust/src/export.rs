//! Go's `Exporter`: one export of the PC's event logs to its folder on the share, the
//! share's archive names its only state (eventlogs.go).

use std::io;
use std::sync::Arc;

use gotime::Time;

use crate::launches::Launches;
use crate::{Log, slug};

gojson::go_struct! {
    /// Go's `Gap`: a stretch of records that left the local log before an export took them.
    pub struct Gap as "eventlogs.Gap" {
        pub log: String = "log" as "string",
        pub lost: u64 = "lost" as "uint64",
    }
}

gojson::go_struct! {
    /// Go's `Behind`: a log whose records from `since` on are missing from the share
    /// although the local log held them before the previous export ran.
    pub struct Behind as "eventlogs.Behind" {
        pub log: String = "log" as "string",
        pub since: String = "since" as "string",
    }
}

gojson::go_struct! {
    /// Go's `Result`: what a run leaves in `~\.home-sync\event-logs.json`, read and
    /// written as Go's `encoding/json` does (`omitempty` fields left out when empty).
    pub struct ExportResult as "eventlogs.Result" {
        pub at: String = "at" as "string",
        #[serde(skip_serializing_if = "String::is_empty")]
        pub last_success: String = "lastSuccess" as "string",
        pub exported: i64 = "exported" as "int",
        pub bytes: i64 = "bytes" as "int64",
        pub pruned: i64 = "pruned" as "int",
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub gaps: Vec<Gap> = "gaps" as "[]eventlogs.Gap",
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub behind: Vec<Behind> = "behind" as "[]eventlogs.Behind",
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub launches: Vec<Launches> = "launches" as "[]eventlogs.Launches",
        #[serde(skip_serializing_if = "String::is_empty")]
        pub error: String = "error" as "string",
    }
}

/// Runs a program with its arguments and answers its output: Go's `Exporter.Run`.
pub type Run = Box<dyn Fn(&str, &[&str]) -> io::Result<String> + Send + Sync>;
/// Reads an exported Security log's process starts for programs over the limit: Go's
/// `Exporter.Count`.
pub type Count = Box<dyn Fn(&str) -> io::Result<Vec<Launches>> + Send + Sync>;

/// Go's `Exporter`: one export. `dir` is this PC's folder on the share, which its account
/// can list, create in and delete from but not read; `staging` is a folder only
/// administrators can read, since an export holds what the Security log holds. `share`
/// lists the share's folders, retrying a Windows network error over a slow link (Go's
/// package variable `Share`); writes to the share are made once.
pub struct Exporter {
    pub dir: String,
    pub staging: String,
    pub keep_bytes: i64,
    pub logs: Vec<Log>,
    pub run: Run,
    pub count: Option<Count>,
    pub now: Box<dyn Fn() -> Time + Send + Sync>,
    /// Each log's export, restart or lag.
    pub log: Arc<logline::Logger>,
    pub share: netfs::Fs,
}

/// Retries per upload, and the wait between them: a NAS that blinks shouldn't fail a run.
const RETRIES: u32 = 2;
#[cfg(not(test))]
fn wait() -> std::time::Duration {
    std::time::Duration::from_secs(10)
}
#[cfg(test)]
fn wait() -> std::time::Duration {
    std::time::Duration::ZERO
}

/// An error's text as Go's `err.Error()` gives it (a system error in Go's words).
fn text(err: &io::Error) -> String {
    goos::text(err)
}

fn other(text: String) -> io::Error {
    io::Error::other(text)
}

const STAMP: &str = "20060102T150405Z";
const PARTIAL: &str = ".partial";

struct Record {
    id: u64,
    created: Time,
}

struct Archive {
    path: String,
    name: String,
    at: Time,
    last: u64,
    size: i64,
}

impl Exporter {
    /// Go's `Export`: copies every log's new records, then prunes. A failed log is reported
    /// and the rest still go: its records stay in the local log for the next run.
    pub fn export(&self) -> ExportResult {
        let mut r = ExportResult {
            at: (self.now)().utc().format(gotime::RFC3339),
            ..ExportResult::default()
        };
        let mut failures = Vec::new();
        for l in &self.logs {
            if let Err(err) = self.export_log(&l.name, &mut r) {
                failures.push(format!("{}: {}", l.name, text(&err)));
            }
        }
        let (pruned, err) = self.prune();
        r.pruned = pruned;
        if let Some(err) = err {
            failures.push(format!("prune: {}", text(&err)));
        }
        r.error = failures.join("; ");
        r
    }

    fn export_log(&self, name: &str, r: &mut ExportResult) -> io::Result<()> {
        let (oldest, newest) = self.span(name)?;
        if newest == 0 {
            return Ok(());
        }
        let dir = gopath::join(&[&self.dir, &slug(name)]);
        let archives = self.list(&dir)?;
        let mut from = oldest;
        let mut previous = Time::default();
        if let Some(a) = archives.last() {
            let last = a.last;
            previous = a.at.clone();
            if last == newest {
                return self.behind(name, newest, &previous, r);
            } else if last > newest {
                // The log was cleared, which restarts its numbering. What was cleared
                // without being exported is unknowable; this is the fresh start.
                self.log.warn(
                    "log restarted its numbering",
                    &[("log", &name), ("newest", &newest), ("exported", &last)],
                );
            } else if last.wrapping_add(1) < oldest {
                r.gaps.push(Gap {
                    log: name.to_string(),
                    lost: oldest - last - 1,
                });
            } else {
                from = last.wrapping_add(1);
            }
        }
        let stem = format!("{}_{from}-{newest}", (self.now)().utc().format(STAMP));
        let evtx = gopath::join(&[&self.staging, &format!("{stem}.evtx")]);
        let archive = gopath::join(&[&self.staging, &format!("{stem}.tar.xz")]);
        let _gone = Remove(vec![archive.clone(), evtx.clone()]);
        let query = format!("/q:*[System[(EventRecordID>={from} and EventRecordID<={newest})]]");
        (self.run)(
            &system("wevtutil.exe"),
            &["epl", name, &evtx, &query, "/ow:true"],
        )?;
        let staged = format!("{stem}.evtx");
        (self.run)(
            &system("tar.exe"),
            &["-cJf", &archive, "-C", &self.staging, &staged],
        )?;
        let size = upload(&archive, &gopath::join(&[&dir, &format!("{stem}.tar.xz")]))?;
        self.log.info(
            "exported",
            &[
                ("log", &name),
                ("from", &from),
                ("to", &newest),
                ("bytes", &size),
            ],
        );
        r.exported += 1;
        r.bytes += size;
        if name == "Security"
            && let Some(count) = &self.count
        {
            r.launches = count(&evtx)
                .map_err(|e| other(format!("counting process starts: {}", text(&e))))?;
        }
        self.behind(name, newest, &previous, r)
    }

    /// Go's `span`: the log's oldest and newest record numbers, read from those records;
    /// newest is 0 for an empty log. wevtutil gli's oldest number and count can't stand in:
    /// treadmill's System log reported an oldest record 2,658 below its real one.
    fn span(&self, name: &str) -> io::Result<(u64, u64)> {
        let Some(first) = self.record(name, "*", false)? else {
            return Ok((0, 0));
        };
        let Some(last) = self.record(name, "*", true)? else {
            return Ok((0, 0));
        };
        Ok((first.id, last.id))
    }

    /// Go's `behind`: checks the run's result against the log itself; a record past the
    /// share's last one, written before the previous export ran, should be on the share by
    /// now.
    fn behind(
        &self,
        name: &str,
        through: u64,
        previous: &Time,
        r: &mut ExportResult,
    ) -> io::Result<()> {
        if previous.is_zero() {
            return Ok(());
        }
        let query = format!("*[System[EventRecordID>{through}]]");
        let Some(next) = self.record(name, &query, false)? else {
            return Ok(());
        };
        if !next.created.before(previous) {
            return Ok(());
        }
        let written = next.created.format(gotime::RFC3339);
        self.log.warn(
            "export behind",
            &[("log", &name), ("from", &next.id), ("written", &written)],
        );
        r.behind.push(Behind {
            log: name.to_string(),
            since: written,
        });
        Ok(())
    }

    /// Go's `record`: the first record matching `query`, oldest or newest first; `None`
    /// when none does.
    fn record(&self, name: &str, query: &str, newest_first: bool) -> io::Result<Option<Record>> {
        let q = format!("/q:{query}");
        let rd = format!("/rd:{newest_first}");
        let out = (self.run)(
            &system("wevtutil.exe"),
            &["qe", name, &q, "/c:1", &rd, "/f:xml"],
        )?;
        if gostrings::strings::trim_space(&out).is_empty() {
            return Ok(None);
        }
        let (Some(id), Some(created)) = (record_id(&out), record_created(&out)) else {
            let head: String = out.chars().take(200).collect();
            return Err(other(format!(
                "reading {name}: no record number or time in {}",
                gostrings::strconv::quote(&head)
            )));
        };
        let id = gostrings::strconv::parse_uint(id, 10, 64)
            .map_err(|e| other(format!("reading {name}: {e}")))?;
        let created = gotime::parse(gotime::RFC3339_NANO, created)
            .map_err(|e| other(format!("reading {name}: {e}")))?;
        Ok(Some(Record { id, created }))
    }

    /// Go's `prune`: deletes the oldest archives until the PC's folder fits `keep_bytes`.
    /// Each log's newest archive stays whatever its size: its name is where that log's next
    /// export starts. A leftover upload goes too. Answers how many it removed, and the
    /// error that stopped it.
    fn prune(&self) -> (i64, Option<io::Error>) {
        let logs = match self.share.read_dir(&self.dir) {
            Ok(logs) => logs,
            Err(e) if goos::is_not_exist(&e) => return (0, None),
            Err(e) => return (0, Some(e)),
        };
        let mut all = Vec::new();
        let mut total: i64 = 0;
        for d in &logs {
            let dir = gopath::join(&[&self.dir, d.name()]);
            if !d.is_dir() {
                continue;
            }
            let archives = match self.list(&dir) {
                Ok(a) => a,
                Err(e) => return (0, Some(e)),
            };
            let n = archives.len();
            for (i, a) in archives.into_iter().enumerate() {
                total += a.size;
                if i + 1 < n {
                    all.push(a);
                }
            }
            let leftovers =
                gopath::glob(&gopath::join(&[&dir, &format!("*{PARTIAL}")])).unwrap_or_default();
            for f in leftovers {
                let _ = goos::remove(&f);
            }
        }
        // Go's sort.Slice: archives of the same name in two logs' folders may come in
        // either order there; here they keep the folders' order.
        all.sort_by(|a, b| a.name.cmp(&b.name));
        let mut removed = 0;
        for a in all {
            if total <= self.keep_bytes {
                break;
            }
            if let Err(e) = goos::remove(&a.path) {
                return (removed, Some(e));
            }
            total -= a.size;
            removed += 1;
        }
        (removed, None)
    }

    /// Go's `list`: a log folder's finished archives, oldest first; a missing folder has
    /// none.
    fn list(&self, dir: &str) -> io::Result<Vec<Archive>> {
        let entries = match self.share.read_dir(dir) {
            Ok(e) => e,
            Err(e) if goos::is_not_exist(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for entry in entries {
            let Some((stamp, last)) = archive_name(entry.name()) else {
                continue;
            };
            let info = entry.info()?;
            let at = gotime::parse(STAMP, stamp).map_err(|e| other(e.to_string()))?;
            let last =
                gostrings::strconv::parse_uint(last, 10, 64).map_err(|e| other(e.to_string()))?;
            out.push(Archive {
                path: gopath::join(&[dir, entry.name()]),
                name: entry.name().to_string(),
                at,
                last,
                size: info.len() as i64,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
}

/// Removes its files when dropped, as the Go's deferred `os.Remove`s.
struct Remove(Vec<String>);

impl Drop for Remove {
    fn drop(&mut self) {
        for f in &self.0 {
            let _ = goos::remove(f);
        }
    }
}

/// Go's `upload`: writes beside the target and renames, so a list never finds half an
/// archive. The account can't read, so the file opens write-only.
fn upload(src: &str, target: &str) -> io::Result<i64> {
    goos::mkdir_all(&gopath::dir(target), 0o755)?;
    let mut attempt = 0;
    loop {
        let r = upload_once(src, target);
        if r.is_ok() || attempt == RETRIES {
            return r;
        }
        std::thread::sleep(wait());
        attempt += 1;
    }
}

fn upload_once(src: &str, target: &str) -> io::Result<i64> {
    let mut input = goos::open(src)?;
    let tmp = format!("{target}{PARTIAL}");
    let mut out = goos::open_file(&tmp, goos::O_WRONLY | goos::O_CREATE | goos::O_TRUNC, 0o644)?;
    let copied = io::copy(&mut input, &mut out);
    drop(out);
    let r = copied.and_then(|size| goos::rename(&tmp, target).map(|()| size as i64));
    if r.is_err() {
        let _ = goos::remove(&tmp);
    }
    r
}

/// Go's `system`: a program's fixed path; this runs elevated and never searches PATH.
fn system(exe: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_default();
    gopath::join(&[&root, "System32", exe])
}

/// Go's `recordID` pattern, `<EventRecordID>(\d+)</EventRecordID>`: the first match's
/// digits.
fn record_id(out: &str) -> Option<&str> {
    const OPEN: &str = "<EventRecordID>";
    const CLOSE: &str = "</EventRecordID>";
    let mut at = 0;
    while let Some(i) = out[at..].find(OPEN) {
        let start = at + i + OPEN.len();
        let digits = out[start..].bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && out[start + digits..].starts_with(CLOSE) {
            return Some(&out[start..start + digits]);
        }
        at = at + i + 1;
    }
    None
}

/// Go's `recordCreated` pattern, `<TimeCreated SystemTime=['"]([^'"]+)['"]`: the first
/// match's time.
fn record_created(out: &str) -> Option<&str> {
    const OPEN: &str = "<TimeCreated SystemTime=";
    let quote = |c: u8| c == b'\'' || c == b'"';
    let mut at = 0;
    while let Some(i) = out[at..].find(OPEN) {
        let start = at + i + OPEN.len();
        let rest = &out.as_bytes()[start..];
        if rest.first().copied().is_some_and(quote) {
            let n = rest[1..].iter().take_while(|&&c| !quote(c)).count();
            if n > 0 && rest.get(1 + n).copied().is_some_and(quote) {
                return Some(&out[start + 1..start + 1 + n]);
            }
        }
        at = at + i + 1;
    }
    None
}

/// Go's `archiveName` pattern, `^(\d{8}T\d{6}Z)_\d+-(\d+)\.tar\.xz$`: an archive's time
/// stamp and last record number.
fn archive_name(name: &str) -> Option<(&str, &str)> {
    let b = name.as_bytes();
    let digits = |from: usize| b[from..].iter().take_while(|c| c.is_ascii_digit()).count();
    if b.len() < 16
        || digits(0) < 8
        || b[8] != b'T'
        || !b[9..15].iter().all(u8::is_ascii_digit)
        || b[15] != b'Z'
    {
        return None;
    }
    let stamp = &name[..16];
    let rest = &name[16..];
    let rest = rest.strip_prefix('_')?;
    let first = rest.bytes().take_while(u8::is_ascii_digit).count();
    let rest = rest[first..].strip_prefix('-').filter(|_| first > 0)?;
    let last = rest.strip_suffix(".tar.xz")?;
    if last.is_empty() || !last.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((stamp, last))
}
