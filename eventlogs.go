// Package eventlogs copies this PC's Windows event logs to the NAS, a rolling window
// for diagnosing a failure after the local logs have moved on (HOMECFG-156).
//
// The share holds <pc>\<log>\<time>_<first>-<last>.tar.xz, one archive of one .evtx
// per run and log. Those names are the only state: the highest record number there
// is where the next export starts, so a crash, an outage or a rebuilt PC can neither
// repeat a record nor skip one the local log still holds.
//
// It is public because home-sync, in its own repository (romaine-life/home-sync,
// AHT-231), sizes and enables the same logs (Logs) and holds off sleep as an export does.
package eventlogs

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"forgejo.romaine.life/romaine-life/netfs"
	"github.com/romaine-life/logline"
)

const gb = 1 << 30

// Log is one Windows event log: exported, and sized by home-sync when MaxBytes is
// set. A log without a size holds far more than an export interval at its default.
type Log struct {
	Name     string
	MaxBytes int64
	Enable   bool
}

var Logs = []Log{
	{Name: "Security", MaxBytes: gb},
	{Name: "PowerShellCore/Operational", MaxBytes: gb},
	{Name: "Microsoft-Windows-PowerShell/Operational", MaxBytes: gb},
	{Name: "Windows PowerShell", MaxBytes: gb},
	{Name: "Microsoft-Windows-TaskScheduler/Operational", Enable: true},
	{Name: "System"},
	{Name: "Application"},
}

// Gap is a stretch of records that left the local log before an export took them.
type Gap struct {
	Log  string `json:"log"`
	Lost uint64 `json:"lost"`
}

// Behind is a log whose records from Since on are missing from the share although
// the local log held them before the previous export ran.
type Behind struct {
	Log   string `json:"log"`
	Since string `json:"since"`
}

// Result is what a run leaves in ~\.home-sync\event-logs.json.
type Result struct {
	At          string     `json:"at"`
	LastSuccess string     `json:"lastSuccess,omitempty"`
	Exported    int        `json:"exported"`
	Bytes       int64      `json:"bytes"`
	Pruned      int        `json:"pruned"`
	Gaps        []Gap      `json:"gaps,omitempty"`
	Behind      []Behind   `json:"behind,omitempty"`
	Launches    []Launches `json:"launches,omitempty"`
	Error       string     `json:"error,omitempty"`
}

// Exporter runs one export. Dir is this PC's folder on the share, which its account
// can list, create in and delete from but not read; Staging is a folder only
// administrators can read, since an export holds what the Security log holds.
type Exporter struct {
	Dir, Staging string
	KeepBytes    int64
	Logs         []Log
	Run          func(name string, args ...string) (string, error)
	// Count reads an exported Security log's process starts for programs over the limit.
	Count func(evtx string) ([]Launches, error)
	Now   func() time.Time
	Log   *logline.Logger // each log's export, restart or lag
}

// Retries and the wait between them, per upload: a NAS that blinks shouldn't fail a run.
var (
	retries = 2
	wait    = 10 * time.Second
)

// Export copies every log's new records, then prunes. A failed log is reported and
// the rest still go: its records stay in the local log for the next run.
func (x Exporter) Export() Result {
	r := Result{At: x.Now().UTC().Format(time.RFC3339)}
	var failures []string
	for _, l := range x.Logs {
		if err := x.exportLog(l.Name, &r); err != nil {
			failures = append(failures, l.Name+": "+err.Error())
		}
	}
	pruned, err := x.prune()
	r.Pruned = pruned
	if err != nil {
		failures = append(failures, "prune: "+err.Error())
	}
	r.Error = strings.Join(failures, "; ")
	return r
}

func (x Exporter) exportLog(name string, r *Result) error {
	oldest, newest, err := x.span(name)
	if err != nil || newest == 0 {
		return err
	}
	dir := filepath.Join(x.Dir, Slug(name))
	archives, err := list(dir)
	if err != nil {
		return err
	}
	from := oldest
	var previous time.Time
	if len(archives) > 0 {
		last := archives[len(archives)-1].last
		previous = archives[len(archives)-1].at
		switch {
		case last == newest:
			return x.behind(name, newest, previous, r)
		case last > newest:
			// The log was cleared, which restarts its numbering. What was cleared
			// without being exported is unknowable; this is the fresh start.
			x.Log.Warn("log restarted its numbering", "log", name, "newest", newest, "exported", last)
		case last+1 < oldest:
			r.Gaps = append(r.Gaps, Gap{Log: name, Lost: oldest - last - 1})
		default:
			from = last + 1
		}
	}
	stem := fmt.Sprintf("%s_%d-%d", x.Now().UTC().Format(stamp), from, newest)
	evtx := filepath.Join(x.Staging, stem+".evtx")
	archive := filepath.Join(x.Staging, stem+".tar.xz")
	defer os.Remove(evtx)
	defer os.Remove(archive)
	query := fmt.Sprintf("/q:*[System[(EventRecordID>=%d and EventRecordID<=%d)]]", from, newest)
	if _, err := x.Run(system("wevtutil.exe"), "epl", name, evtx, query, "/ow:true"); err != nil {
		return err
	}
	if _, err := x.Run(system("tar.exe"), "-cJf", archive, "-C", x.Staging, stem+".evtx"); err != nil {
		return err
	}
	size, err := upload(archive, filepath.Join(dir, stem+".tar.xz"))
	if err != nil {
		return err
	}
	x.Log.Info("exported", "log", name, "from", from, "to", newest, "bytes", size)
	r.Exported++
	r.Bytes += size
	if name == "Security" && x.Count != nil {
		launches, err := x.Count(evtx)
		if err != nil {
			return fmt.Errorf("counting process starts: %w", err)
		}
		r.Launches = launches
	}
	return x.behind(name, newest, previous, r)
}

// span is the log's oldest and newest record numbers, read from those records;
// newest is 0 for an empty log. wevtutil gli's oldest number and count can't stand
// in: treadmill's System log reported an oldest record 2,658 below its real one.
func (x Exporter) span(name string) (oldest, newest uint64, err error) {
	first, err := x.record(name, "*", false)
	if err != nil || first == nil {
		return 0, 0, err
	}
	last, err := x.record(name, "*", true)
	if err != nil || last == nil {
		return 0, 0, err
	}
	return first.id, last.id, nil
}

// behind checks the run's result against the log itself: a record past the share's
// last one, written before the previous export ran, should be on the share by now.
func (x Exporter) behind(name string, through uint64, previous time.Time, r *Result) error {
	if previous.IsZero() {
		return nil
	}
	next, err := x.record(name, fmt.Sprintf("*[System[EventRecordID>%d]]", through), false)
	if err != nil || next == nil || !next.created.Before(previous) {
		return err
	}
	x.Log.Warn("export behind", "log", name, "from", next.id, "written", next.created.Format(time.RFC3339))
	r.Behind = append(r.Behind, Behind{Log: name, Since: next.created.Format(time.RFC3339)})
	return nil
}

type record struct {
	id      uint64
	created time.Time
}

var (
	recordID      = regexp.MustCompile(`<EventRecordID>(\d+)</EventRecordID>`)
	recordCreated = regexp.MustCompile(`<TimeCreated SystemTime=['"]([^'"]+)['"]`)
)

// record is the first record matching query, oldest or newest first; nil when none does.
func (x Exporter) record(name, query string, newestFirst bool) (*record, error) {
	out, err := x.Run(system("wevtutil.exe"), "qe", name, "/q:"+query, "/c:1", fmt.Sprintf("/rd:%t", newestFirst), "/f:xml")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(out) == "" {
		return nil, nil
	}
	id, created := recordID.FindStringSubmatch(out), recordCreated.FindStringSubmatch(out)
	if id == nil || created == nil {
		return nil, fmt.Errorf("reading %s: no record number or time in %.200q", name, out)
	}
	var rec record
	if rec.id, err = strconv.ParseUint(id[1], 10, 64); err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}
	if rec.created, err = time.Parse(time.RFC3339Nano, created[1]); err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}
	return &rec, nil
}

// prune deletes the oldest archives until the PC's folder fits KeepBytes. Each log's
// newest archive stays whatever its size: its name is where that log's next export
// starts. A leftover upload goes too.
func (x Exporter) prune() (int, error) {
	logs, err := Share.ReadDir(x.Dir)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var all []archive
	var total int64
	for _, d := range logs {
		dir := filepath.Join(x.Dir, d.Name())
		if !d.IsDir() {
			continue
		}
		archives, err := list(dir)
		if err != nil {
			return 0, err
		}
		for i, a := range archives {
			total += a.size
			if i < len(archives)-1 {
				all = append(all, a)
			}
		}
		leftovers, _ := filepath.Glob(filepath.Join(dir, "*"+partial))
		for _, f := range leftovers {
			os.Remove(f)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].name < all[j].name })
	removed := 0
	for _, a := range all {
		if total <= x.KeepBytes {
			break
		}
		if err := os.Remove(a.path); err != nil {
			return removed, err
		}
		total -= a.size
		removed++
	}
	return removed, nil
}

const (
	stamp   = "20060102T150405Z"
	partial = ".partial"
)

// Slug is a log's folder name: "Windows PowerShell" -> "Windows-PowerShell".
func Slug(log string) string {
	return strings.NewReplacer("/", "_", " ", "-").Replace(log)
}

type archive struct {
	path, name string
	at         time.Time
	last       uint64
	size       int64
}

var archiveName = regexp.MustCompile(`^(\d{8}T\d{6}Z)_\d+-(\d+)\.tar\.xz$`)

// list is a log folder's finished archives, oldest first; a missing folder has none.
func list(dir string) ([]archive, error) {
	entries, err := Share.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []archive
	for _, entry := range entries {
		m := archiveName.FindStringSubmatch(entry.Name())
		if m == nil {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		at, err := time.Parse(stamp, m[1])
		if err != nil {
			return nil, err
		}
		last, err := strconv.ParseUint(m[2], 10, 64)
		if err != nil {
			return nil, err
		}
		out = append(out, archive{filepath.Join(dir, entry.Name()), entry.Name(), at, last, info.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

// upload writes beside the target and renames, so a list never finds half an archive.
// The account can't read, so the file opens write-only.
func upload(src, target string) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return 0, err
	}
	var size int64
	var err error
	for attempt := 0; ; attempt++ {
		if size, err = uploadOnce(src, target); err == nil || attempt == retries {
			return size, err
		}
		time.Sleep(wait)
	}
}

func uploadOnce(src, target string) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	tmp := target + partial
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, err
	}
	size, err := io.Copy(out, in)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp, target)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return size, err
}

// system is a program's fixed path: this runs elevated and never searches PATH.
func system(exe string) string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", exe)
}

// Share lists the export share's folders, retrying a Windows network error over a slow
// link (agent-tools' netfs) rather than failing the export; event-logs points its retry
// lines at its trace. Writes to the share are made once.
var Share = netfs.New(netfs.Options{})
