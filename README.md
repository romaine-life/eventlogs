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

## Testing

`go test ./...`; the export tests are Windows-only.

## Shipping

A library: the `release-module` topic in
[pipeline-templates](https://forgejo.romaine.life/romaine-life/pipeline-templates)' `fleet.json`
tags each merge that changes the code, and every fleet repository whose `go.mod` requires it
gets a take-up. Forgejo pushes it to its public GitHub copy, which `proxy.golang.org` serves to
builds outside CI.
