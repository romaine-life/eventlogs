package eventlogs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forgejo.romaine.life/ordos/logline"
)

// fakeLogs stands in for wevtutil and tar: spans is each log's oldest and newest
// record, record n was written n minutes into November, and a run's archive holds
// the query it was exported with. short makes a log's newest-first read land that
// many records early, as a run that misjudges the newest record would.
type fakeLogs struct {
	spans map[string][2]uint64
	short map[string]uint64
	fail  string
	calls []string
}

var november = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func event(id uint64) string {
	at := november.Add(time.Duration(id) * time.Minute).Format("2006-01-02T15:04:05.0000000Z")
	return fmt.Sprintf("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID></System></Event>\r\n", at, id)
}

func (f *fakeLogs) run(t *testing.T) func(string, ...string) (string, error) {
	return func(name string, args ...string) (string, error) {
		f.calls = append(f.calls, filepath.Base(name)+" "+strings.Join(args, " "))
		switch {
		case filepath.Base(name) == "wevtutil.exe" && args[0] == "qe":
			s := f.spans[args[1]]
			if s[1] == 0 {
				return "", nil
			}
			query := strings.TrimPrefix(args[2], "/q:")
			switch {
			case query == "*" && args[4] == "/rd:true":
				return event(s[1] - f.short[args[1]]), nil
			case query == "*":
				return event(s[0]), nil
			}
			var after uint64
			if _, err := fmt.Sscanf(query, "*[System[EventRecordID>%d]]", &after); err != nil {
				t.Fatalf("unexpected query %s", query)
			}
			if after >= s[1] {
				return "", nil
			}
			return event(max(after+1, s[0])), nil
		case filepath.Base(name) == "wevtutil.exe" && args[0] == "epl":
			if args[1] == f.fail {
				return "", errors.New("export failed")
			}
			return "", os.WriteFile(args[2], []byte(args[3]), 0o600)
		case filepath.Base(name) == "tar.exe":
			b, err := os.ReadFile(filepath.Join(args[3], args[4]))
			if err != nil {
				return "", err
			}
			return "", os.WriteFile(args[1], b, 0o600)
		}
		t.Fatalf("unexpected command %s %v", name, args)
		return "", nil
	}
}

// traceChecked is an export's trace that fails the test, at its end, on a line that isn't
// a standard line (logline, AHT-204).
func traceChecked(t *testing.T) io.Writer {
	var trace bytes.Buffer
	t.Cleanup(func() {
		for _, line := range strings.Split(strings.TrimSuffix(trace.String(), "\n"), "\n") {
			if _, err := logline.Parse(line); line != "" && err != nil {
				t.Errorf("trace line %q: %v", line, err)
			}
		}
	})
	return &trace
}

func exporter(t *testing.T, f *fakeLogs, logs ...string) Exporter {
	t.Helper()
	x := Exporter{Dir: t.TempDir(), Staging: t.TempDir(), KeepBytes: 1 << 40, Run: f.run(t), Log: logline.New(traceChecked(t))}
	moment := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	x.Now = func() time.Time { moment = moment.Add(time.Minute); return moment }
	for _, l := range logs {
		x.Logs = append(x.Logs, Log{Name: l})
	}
	return x
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range found {
		found[i] = filepath.Base(found[i])
	}
	return found
}

func TestRunsContinueEachOtherWithoutRepeatOrGap(t *testing.T) {
	f := &fakeLogs{spans: map[string][2]uint64{"Security": {100, 199}}}
	x := exporter(t, f, "Security")
	if r := x.Export(); r.Error != "" || r.Exported != 1 || len(r.Gaps) != 0 {
		t.Fatalf("first run: %+v", r)
	}
	f.spans["Security"] = [2]uint64{150, 260}
	if r := x.Export(); r.Error != "" || r.Exported != 1 || len(r.Gaps) != 0 {
		t.Fatalf("second run: %+v", r)
	}
	got := strings.Join(names(t, filepath.Join(x.Dir, "Security")), " ")
	for _, want := range []string{"_100-199.tar.xz", "_200-260.tar.xz"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%s missing from %s", want, got)
		}
	}
	calls := strings.Join(f.calls, "\n")
	if !strings.Contains(calls, "EventRecordID>=200 and EventRecordID<=260") {
		t.Fatalf("second export's range: %s", calls)
	}
	f.calls = nil
	if r := x.Export(); r.Exported != 0 {
		t.Fatalf("nothing new still exported: %+v", r)
	}
}

func TestRolloverIsReportedAsAGap(t *testing.T) {
	f := &fakeLogs{spans: map[string][2]uint64{"Security": {1, 10}}}
	x := exporter(t, f, "Security")
	x.Export()
	f.spans["Security"] = [2]uint64{50, 60}
	r := x.Export()
	if len(r.Gaps) != 1 || r.Gaps[0].Lost != 39 {
		t.Fatalf("gap: %+v", r)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "EventRecordID>=50 and EventRecordID<=60") {
		t.Fatalf("resumes from what's left: %v", f.calls)
	}
}

func TestClearedLogStartsOverWithoutClaimingAGap(t *testing.T) {
	f := &fakeLogs{spans: map[string][2]uint64{"Security": {1, 1000}}}
	x := exporter(t, f, "Security")
	x.Export()
	f.spans["Security"] = [2]uint64{1, 5}
	r := x.Export()
	if len(r.Gaps) != 0 || r.Exported != 1 {
		t.Fatalf("cleared log: %+v", r)
	}
	f.spans["Security"] = [2]uint64{1, 8}
	x.Export()
	if !strings.Contains(strings.Join(f.calls, "\n"), "EventRecordID>=6 and EventRecordID<=8") {
		t.Fatalf("the newest archive leads after a restart, not the highest number: %v", f.calls)
	}
}

func TestAShareThatFallsBehindTheLogIsReported(t *testing.T) {
	f := &fakeLogs{spans: map[string][2]uint64{"System": {100, 199}}, short: map[string]uint64{"System": 50}}
	x := exporter(t, f, "System")
	if r := x.Export(); r.Error != "" || len(r.Behind) != 0 {
		t.Fatalf("a first run has no earlier export to have caught up to: %+v", r)
	}
	r := x.Export()
	if len(r.Behind) != 1 || r.Behind[0].Log != "System" || r.Behind[0].Since != november.Add(150*time.Minute).Format(time.RFC3339) {
		t.Fatalf("behind from record 150: %+v", r)
	}
	f.short = nil
	if r := x.Export(); r.Exported != 1 || len(r.Behind) != 0 {
		t.Fatalf("caught up: %+v", r)
	}
}

func TestRecordsWrittenSinceThePreviousExportAreNotBehind(t *testing.T) {
	f := &fakeLogs{spans: map[string][2]uint64{"System": {100, 199}}, short: map[string]uint64{"System": 50}}
	x := exporter(t, f, "System")
	x.Now = func() time.Time { return november.Add(120 * time.Minute) }
	x.Export()
	if r := x.Export(); len(r.Behind) != 0 {
		t.Fatalf("records 150-199 were written after the export at minute 120: %+v", r)
	}
}

func TestEmptyLogExportsNothing(t *testing.T) {
	f := &fakeLogs{spans: map[string][2]uint64{"Microsoft-Windows-TaskScheduler/Operational": {0, 0}}}
	x := exporter(t, f, "Microsoft-Windows-TaskScheduler/Operational")
	if r := x.Export(); r.Exported != 0 || r.Error != "" {
		t.Fatalf("%+v", r)
	}
}

func TestOneLogFailingDoesNotStopTheRest(t *testing.T) {
	f := &fakeLogs{fail: "Security", spans: map[string][2]uint64{"Security": {1, 5}, "System": {1, 5}}}
	x := exporter(t, f, "Security", "System")
	r := x.Export()
	if r.Exported != 1 || !strings.Contains(r.Error, "Security") {
		t.Fatalf("%+v", r)
	}
	f.fail = ""
	if r := x.Export(); r.Exported != 1 || r.Error != "" {
		t.Fatalf("retry: %+v", r)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "EventRecordID>=1 and EventRecordID<=5") {
		t.Fatal("the failed log's records were skipped")
	}
}

func TestPruneDropsOldestAcrossLogsButNeverALogsNewest(t *testing.T) {
	f := &fakeLogs{}
	x := exporter(t, f)
	for _, p := range []string{
		`Security\20261101T000000Z_1-10.tar.xz`,
		`Security\20261103T000000Z_11-20.tar.xz`,
		`System\20261102T000000Z_1-5.tar.xz`,
		`System\20261104T000000Z_6-9.tar.xz`,
		`Application\20260101T000000Z_1-3.tar.xz`,
		`Security\20261104T000000Z_21-30.tar.xz.partial`,
	} {
		file := filepath.Join(x.Dir, p)
		os.MkdirAll(filepath.Dir(file), 0o755)
		os.WriteFile(file, make([]byte, 100), 0o600)
	}
	x.KeepBytes = 300
	removed, err := x.prune()
	if err != nil || removed != 2 {
		t.Fatalf("removed %d, %v", removed, err)
	}
	if got := strings.Join(names(t, filepath.Join(x.Dir, "Security")), " "); got != "20261103T000000Z_11-20.tar.xz" {
		t.Fatalf("Security: %s", got)
	}
	if got := strings.Join(names(t, filepath.Join(x.Dir, "System")), " "); got != "20261104T000000Z_6-9.tar.xz" {
		t.Fatalf("System: %s", got)
	}
	if got := strings.Join(names(t, filepath.Join(x.Dir, "Application")), " "); got != "20260101T000000Z_1-3.tar.xz" {
		t.Fatalf("a log's only archive holds its place, however old: %s", got)
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"Security":                   "Security",
		"Windows PowerShell":         "Windows-PowerShell",
		"PowerShellCore/Operational": "PowerShellCore_Operational",
	} {
		if got := Slug(in); got != want {
			t.Fatalf("%s: %s", in, got)
		}
	}
}

// The Security export, and only it, is counted for programs launching too much, and a
// count that fails is the run's error.
func TestSecurityExportIsCountedForLaunches(t *testing.T) {
	f := &fakeLogs{spans: map[string][2]uint64{"Security": {1, 10}, "System": {1, 10}}}
	x := exporter(t, f, "Security", "System")
	var counted []string
	x.Count = func(evtx string) ([]Launches, error) {
		counted = append(counted, filepath.Base(evtx))
		if _, err := os.Stat(evtx); err != nil {
			t.Fatalf("counted %s after it was removed: %v", evtx, err)
		}
		return []Launches{{Program: `C:\x\busy.exe`, Count: 5000}}, nil
	}
	r := x.Export()
	if len(counted) != 1 || len(r.Launches) != 1 || r.Launches[0].Count != 5000 {
		t.Fatalf("counted %v, result %+v", counted, r)
	}
	f.spans["Security"] = [2]uint64{1, 20}
	x.Count = func(string) ([]Launches, error) { return nil, errors.New("wevtutil failed") }
	if r := x.Export(); !strings.Contains(r.Error, "counting process starts") {
		t.Fatalf("a failed count left no error: %+v", r)
	}
}
