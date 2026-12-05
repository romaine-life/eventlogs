# eventlogs

Copies a PC's Windows event logs to the NAS, a rolling window for diagnosing a failure after the
local logs have moved on ([HOMECFG-156](https://openproject.home.romaine.life/wp/HOMECFG-156)). The share
holds one `.tar.xz` archive of one `.evtx` per run and log, named by its time and its first and last
record numbers. Those names are the only state: the highest record number there is where the next
export starts, so a crash, an outage or a rebuilt PC can neither repeat a record nor skip one the
local log still holds. home-sync sizes and enables the same logs (`Logs`); event-logs runs the export.

It was at-home-tools' `eventlogs` package until shared packages got repositories of their own
([AGT-85](https://openproject.home.romaine.life/wp/AGT-85),
[AHT-258](https://openproject.home.romaine.life/wp/AHT-258)).

## Using it

```text
require forgejo.romaine.life/romaine-life/eventlogs v0.1.0
```

```go
import "forgejo.romaine.life/romaine-life/eventlogs"
```

The Rust crate in `rust/` is the Go package's conversion
([ATT-92](https://openproject.home.romaine.life/wp/ATT-92),
[ATT-52](https://openproject.home.romaine.life/wp/ATT-52)), landing a part at a time; the Go
stays until its users have moved. Taken by tag:

```toml
eventlogs = { git = "https://forgejo.romaine.life/romaine-life/eventlogs", tag = "<the latest release tag>" }
```

| Go | Rust |
| --- | --- |
| `Logs`, `Log` | `logs()`, `Log` (`name`, `max_bytes`, `enable`) |
| `StayAwake` | `stay_awake` (Windows) |
| `Slug`, `PCName` | `slug`, `pc_name` |
| `Start`, `Launches`, `LaunchLimit`, `Ancestry`, `CountLaunches` | `Start`, `Launches`, `LAUNCH_LIMIT`, `Ancestry`, `count_launches` |
| `Exporter`, `Export`, `Result`, `Gap`, `Behind` | `Exporter`, `export`, `ExportResult`, `Gap`, `Behind`; the result reads and writes as Go's JSON does (gojson) |
| `Share` (a package variable) | `Exporter::share`, a `netfs::Fs` |
| `Connect`, `PrepareStaging`, `ClearStaging`, `Command`, `LaunchCounter`, `ReadStarts`, `LiveAncestry` | not yet: the Windows calls are the next part |

What differs from the Go, on purpose or as a known gap:

- Programs with the same count: Go lists them in its map's order, which changes from run to
  run; `count_launches` lists them by name, one of Go's orders.
- Archives of the same name in two logs' folders: Go's prune sorts with `sort.Slice`, which
  may order them either way past a dozen archives; here they keep their folders' order, which
  is Go's order for a dozen or fewer.
- A command's output is text: `Run` answers a `String`, where Go keeps the bytes, so a byte
  that isn't UTF-8 in wevtutil's output would be quoted differently in a "no record number"
  error.
- The upload's file is closed without a check: Rust drops a file without a close error, where
  Go would report one from `Close`.

## Testing

`go test ./...`; the export tests are Windows-only. `cargo test` carries every Go test over.

The comparison with Go runs only when `CMP_DIR` names a scratch folder: `go test -run
'^TestCompare$' .` (`compare_test.go`) writes generated inputs and Go's answers there, and `cargo
test compare -- --nocapture` (`rust/src/compare.rs`) checks the crate against them, printing the
counts and every difference. On 2026-12-03 (Go 1.26.4, Windows), 9,298 cases, every answer Go's:

- `CountLaunches`: 3,016 cases, 3,000 of up to 140 generated process starts (PIDs reused, hosts,
  versioned and upper-case names, slashes either way, a Turkish dotted capital, empty names;
  limits from -1; exempt names in any case; an ancestry or none, with cycles and chains past
  16 steps), and the Go tests' shapes.
- `PCName`: 326 registration files (the Go test's, a missing file, names in any case, a BOM,
  broken JSON, the wrong types, broken UTF-8, and 300 generated from JSON pieces), each
  answer and error as worded.
- `Slug` and `Logs`.
- `Export`: 408 scenarios of 990 runs against a scripted wevtutil and tar (the Go tests'
  fakeLogs, with more ways to fail): logs that move on, roll over, are cleared, fall behind,
  are empty; an export that fails, reads that answer garbage, record numbers out of range,
  impossible times; tar leaving a folder, so the upload's read fails and is retried; a count
  that answers or fails; a share holding leftovers, junk, odd names, a folder where an archive
  belongs, a file where a folder belongs; prunes to 0, 50 and 300 bytes. Each run is compared
  by its result as Go's JSON (and Go's JSON read back and written again), its trace lines past
  their time and PID, every command it ran, and the share and staging folders after it.

Not run against the real thing: wevtutil, tar and the NAS share are stand-ins here (the
share a local folder). Linux: the crate builds and its tests run there on CI; the comparison
was recorded on Windows only.

## Shipping

A library: the `release-module` topic in
[pipeline-templates](https://forgejo.romaine.life/romaine-life/pipeline-templates)' `fleet.json`
tags each merge that changes the code, and every fleet repository whose `go.mod` requires it
gets a take-up. Forgejo pushes it to its public GitHub copy, which `proxy.golang.org` serves to
builds outside CI.
