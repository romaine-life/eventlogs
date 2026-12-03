//! Go's `CountLaunches`: which programs started too many processes in an hour (launches.go).

use std::collections::{BTreeMap, HashMap, HashSet};

use gotime::{Duration, Time};

gojson::go_struct! {
    /// Go's `Launches`: a program that started more processes in an hour than the limit.
    pub struct Launches as "eventlogs.Launches" {
        pub program: String = "program" as "string",
        pub count: i64 = "count" as "int",
        pub from: String = "from" as "string",
    }
}

/// Go's `LaunchLimit`: the most processes one program may start, itself or through what
/// it starts, in any hour of an export.
pub const LAUNCH_LIMIT: i64 = 1000;

/// Go's `Start`: one process creation record (Security event 4688).
#[derive(Clone, Debug, PartialEq)]
pub struct Start {
    pub at: Time,
    pub pid: u64,
    pub parent: u64,
    pub image: String,
    pub parent_image: String,
}

/// Go's `Ancestry`: the start of process `pid` before a time, for a program whose own
/// start came before the records; `None` when it can't be found.
pub type Ancestry<'a> = &'a dyn Fn(u64, &Time) -> Option<Start>;

/// Hosts start other programs on their behalf: a service, a scheduled task, an app opened
/// from the desktop. What a host starts counts as a program of its own.
fn host(name: &str) -> bool {
    matches!(name, "svchost.exe" | "services.exe" | "explorer.exe")
}

/// Go's `base`: an image's file name in lower case, either slash a separator.
fn base(image: &str) -> String {
    gostrings::strings::to_lower(&gopath::base(&image.replace('\\', "/")))
}

/// How long a process must go on starting others to count as a program of its own rather
/// than a step of whatever started it: Go's `resident`, ten minutes.
const RESIDENT: Duration = Duration(10 * Duration::MINUTE.0);

/// A process outside the records that a chain hangs from: its PID and the first start
/// under it, as Go's `outside`.
struct Outside {
    pid: u64,
    before: Time,
}

/// Go's `CountLaunches`: each program that started more than `limit` processes in an hour,
/// with its busiest hour, most first. A launch counts against the program its chain belongs
/// to: the nearest ancestor that started before the records, was started by a host, or went
/// on starting processes for longer than ten minutes. Programs are named by file name, so
/// releases in versioned folders are one program. Programs in `exempt` are never reported,
/// nor anything they started: before reporting a chain whose top started before the
/// records, `lookup` follows it up.
///
/// Go orders programs with the same count as its map gives them, which varies from run to
/// run; here they are in name order, one of Go's orders.
pub fn count_launches(
    mut starts: Vec<Start>,
    limit: i64,
    exempt: &[&str],
    lookup: Option<Ancestry<'_>>,
) -> Vec<Launches> {
    starts.sort_by(|a, b| a.at.compare(&b.at));

    // Each start's parent within the records, by index, and how long its subtree went on
    // starting processes. A PID names the latest process started with it.
    let mut latest: HashMap<u64, usize> = HashMap::new();
    let mut parent: Vec<Option<usize>> = vec![None; starts.len()];
    let mut last: Vec<Time> = Vec::with_capacity(starts.len());
    for (i, s) in starts.iter().enumerate() {
        parent[i] = latest.get(&s.parent).copied();
        latest.insert(s.pid, i);
        last.push(s.at.clone());
    }
    for i in (0..starts.len()).rev() {
        if let Some(p) = parent[i]
            && last[i].after(&last[p])
        {
            last[p] = last[i].clone();
        }
    }

    let skip: HashSet<String> = exempt
        .iter()
        .map(|n| gostrings::strings::to_lower(n))
        .collect();
    // owner is the program each start's own children count against, and origin the
    // process outside the records its chain hangs from (an index into outsides), or none.
    let mut outsides: Vec<Outside> = Vec::new();
    let mut owner: Vec<String> = vec![String::new(); starts.len()];
    let mut origin: Vec<Option<usize>> = vec![None; starts.len()];
    let mut tops: HashMap<u64, usize> = HashMap::new();
    let mut times: BTreeMap<String, BTreeMap<Option<usize>, Vec<Time>>> = BTreeMap::new();
    for (i, s) in starts.iter().enumerate() {
        let (program, from) = match parent[i] {
            Some(p) => (owner[p].clone(), origin[p]),
            None if host(&base(&s.parent_image)) => (base(&s.image), None),
            None => {
                let o = *tops.entry(s.parent).or_insert_with(|| {
                    outsides.push(Outside {
                        pid: s.parent,
                        before: s.at.clone(),
                    });
                    outsides.len() - 1
                });
                (base(&s.parent_image), Some(o))
            }
        };
        times
            .entry(program.clone())
            .or_default()
            .entry(from)
            .or_default()
            .push(s.at.clone());
        let image = base(&s.image);
        let resident = last[i].sub(&s.at).0 > RESIDENT.0;
        if !skip.contains(&program) && !host(&image) && (skip.contains(&image) || resident) {
            owner[i] = image;
            origin[i] = None;
        } else {
            owner[i] = program;
            origin[i] = from;
        }
    }

    let exempted = |o: &Outside| -> bool {
        let Some(lookup) = lookup else { return false };
        let (mut pid, mut before) = (o.pid, o.before.clone());
        for _ in 0..16 {
            let Some(s) = lookup(pid, &before) else {
                return false;
            };
            let parent = base(&s.parent_image);
            if host(&parent) {
                return false;
            }
            if skip.contains(&parent) {
                return true;
            }
            (pid, before) = (s.parent, s.at);
        }
        false
    };
    let mut out = Vec::new();
    for (program, mut chains) in times {
        if skip.contains(&program) {
            continue;
        }
        let (mut count, mut from) = busiest_hour(&merge(&chains));
        if count > limit && lookup.is_some() {
            chains.retain(|o, _| !o.is_some_and(|o| exempted(&outsides[o])));
            (count, from) = busiest_hour(&merge(&chains));
        }
        if count > limit {
            out.push(Launches {
                program,
                count,
                from: from.utc().format(gotime::RFC3339),
            });
        }
    }
    // Most first; a stable sort keeps the same counts in name order.
    out.sort_by_key(|l| std::cmp::Reverse(l.count));
    out
}

/// Every chain's times together, in order.
fn merge(chains: &BTreeMap<Option<usize>, Vec<Time>>) -> Vec<Time> {
    let mut all: Vec<Time> = chains.values().flatten().cloned().collect();
    all.sort_by(|a, b| a.compare(b));
    all
}

/// Go's `busiestHour`: the most times in any hour, and where that hour starts. `at` is
/// sorted.
fn busiest_hour(at: &[Time]) -> (i64, Time) {
    let (mut best, mut from, mut j) = (0i64, Time::default(), 0usize);
    for i in 0..at.len() {
        while at[i].sub(&at[j]).0 >= Duration::HOUR.0 {
            j += 1;
        }
        let n = (i - j + 1) as i64;
        if n > best {
            (best, from) = (n, at[j].clone());
        }
    }
    (best, from)
}
