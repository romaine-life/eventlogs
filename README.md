# eventlogs

Copies a PC's Windows event logs to the NAS, a rolling window for diagnosing a failure after the
local logs have moved on ([HOMECFG-156](https://openproject.home.romaine.life/wp/HOMECFG-156)). The share
holds one `.tar.xz` archive of one `.evtx` per run and log, named by its time and its first and last
record numbers. Those names are the only state: the highest record number there is where the next
export starts, so a crash, an outage or a rebuilt PC can neither repeat a record nor skip one the
local log still holds. home-sync sizes and enables the same logs (`logs()`);
[event-logs](https://forgejo.romaine.life/romaine-life/event-logs) runs the export.

It was at-home-tools' `eventlogs` package until shared packages got repositories of their own
([AGT-85](https://openproject.home.romaine.life/wp/AGT-85),
[AHT-258](https://openproject.home.romaine.life/wp/AHT-258)), then a Go package with this Rust
crate beside it until event-logs, its last Go user, became Rust
([ORD-120](https://openproject.home.romaine.life/wp/ORD-120)). Its Go releases (up to v0.1.9) keep
their tags.

## Using it

```toml
eventlogs = { git = "https://forgejo.romaine.life/romaine-life/eventlogs", tag = "<the latest release tag>" }
```

- `logs()`, `Log` (`name`, `max_bytes`, `enable`): the logs an export copies and home-sync sizes.
- `stay_awake` (Windows): holds off sleep for the calling thread's life.
- `slug`, `pc_name`: a log's folder name, and this PC's house name from `~\.romaine-device.json`.
- `Start`, `Launches`, `LAUNCH_LIMIT`, `Ancestry`, `count_launches`: programs that started too
  many processes in an hour.
- `Exporter`, `export`, `ExportResult`, `Gap`, `Behind`: one export, and the result file, read and
  written as Go's JSON did (gojson). `Exporter::share` is a `netfs::Fs`.

The Windows calls only event-logs makes (the share's sign-in, the staging folder, running a
command with no window, reading process starts from an exported Security log) are event-logs'
own (its `src/native.rs`).

What differs from the Go package it replaced:

- Programs with the same count: Go listed them in its map's order, which changed from run to
  run; `count_launches` lists them by name, one of Go's orders.
- Archives of the same name in two logs' folders: Go's prune sorted with `sort.Slice`, which
  may order them either way past a dozen archives; here they keep their folders' order.
- A command's output is text: `Run` answers a `String`, so a byte that isn't UTF-8 in wevtutil's
  output would be quoted differently in a "no record number" error.
- The upload's file is closed without a check, where Go would report an error from `Close`.

## Testing

`cargo test`; the export tests run against a scripted wevtutil and tar and a local folder as the
share. It ran beside the Go package against 9,298 generated cases with every answer Go's
(2026-12-03) before the Go went.

## Shipping

A library: the `release-module` topic in
[pipeline-templates](https://forgejo.romaine.life/romaine-life/pipeline-templates)' `fleet.json`
tags each merge that changes the code, and programs take it by that git tag.
