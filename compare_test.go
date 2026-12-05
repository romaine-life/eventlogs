package eventlogs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"forgejo.romaine.life/ordos/logline"
)

// TestCompare writes the Go package's answers over generated inputs into
// $CMP_DIR/go-eventlogs.json, for the Rust crate to be checked against
// (rust/src/compare.rs): CountLaunches over generated process starts, PCName over
// registration files, Slug and Logs, and exports run against a scripted wevtutil and tar
// (cmpLogs), each run's result, trace lines, commands and the share and staging folders
// after it. Without CMP_DIR it does nothing. README.md, Testing.
func TestCompare(t *testing.T) {
	dir := os.Getenv("CMP_DIR")
	if dir == "" {
		t.Skip("CMP_DIR not set")
	}
	// An upload that fails is tried again at once, as the Go tests do.
	wait = 0
	r := rand.New(rand.NewPCG(92, 52))
	out := struct {
		Launches  []cmpLaunches `json:"launches"`
		PCNames   []cmpPCName   `json:"pcNames"`
		Slugs     [][2]string   `json:"slugs"`
		Logs      []Log         `json:"logs"`
		Scenarios []cmpScenario `json:"scenarios"`
	}{Logs: Logs}
	for range 3000 {
		out.Launches = append(out.Launches, launchCase(r))
	}
	out.Launches = append(out.Launches, fixedLaunchCases()...)
	out.PCNames = pcNameCases(t, r)
	for _, s := range []string{"Security", "Windows PowerShell", "PowerShellCore/Operational", "", " / ", "a//b  c", "é/日 本", "Microsoft-Windows-TaskScheduler/Operational"} {
		out.Slugs = append(out.Slugs, [2]string{s, Slug(s)})
	}
	for _, l := range Logs {
		out.Slugs = append(out.Slugs, [2]string{l.Name, Slug(l.Name)})
	}
	for i := range 400 {
		out.Scenarios = append(out.Scenarios, runScenario(t, scenario(r, i)))
	}
	for _, s := range fixedScenarios() {
		out.Scenarios = append(out.Scenarios, runScenario(t, s))
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go-eventlogs.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	runs := 0
	for _, s := range out.Scenarios {
		runs += len(s.Runs)
	}
	t.Logf("%d launch cases, %d PC names, %d slugs, %d scenarios of %d runs", len(out.Launches), len(out.PCNames), len(out.Slugs), len(out.Scenarios), runs)
}

// cmpStart is a Start with its time as Unix nanoseconds.
type cmpStart struct {
	At          int64  `json:"at"`
	PID         uint64 `json:"pid"`
	Parent      uint64 `json:"parent"`
	Image       string `json:"image"`
	ParentImage string `json:"parentImage"`
}

func (c cmpStart) start() Start {
	return Start{At: time.Unix(0, c.At).UTC(), PID: c.PID, Parent: c.Parent, Image: c.Image, ParentImage: c.ParentImage}
}

// cmpLaunches is one CountLaunches call. Lookup, when not nil, is the ancestry: a start
// by PID, found when it began before the time asked about. Go orders programs with the
// same count as its map gives them; the answer is put in name order for those.
type cmpLaunches struct {
	Starts []cmpStart  `json:"starts"`
	Limit  int         `json:"limit"`
	Exempt []string    `json:"exempt"`
	Lookup *[]cmpStart `json:"lookup"`
	Out    []Launches  `json:"out"`
}

func countCase(c cmpLaunches) cmpLaunches {
	var starts []Start
	for _, s := range c.Starts {
		starts = append(starts, s.start())
	}
	var lookup Ancestry
	if c.Lookup != nil {
		table := map[uint64]Start{}
		for _, s := range *c.Lookup {
			table[s.PID] = s.start()
		}
		lookup = func(pid uint64, before time.Time) (Start, bool) {
			s, ok := table[pid]
			return s, ok && s.At.Before(before)
		}
	}
	c.Out = CountLaunches(starts, c.Limit, c.Exempt, lookup)
	sort.SliceStable(c.Out, func(i, j int) bool {
		if c.Out[i].Count != c.Out[j].Count {
			return c.Out[i].Count > c.Out[j].Count
		}
		return c.Out[i].Program < c.Out[j].Program
	})
	return c
}

var cmpImages = []string{
	`C:\x\child.exe`, `C:\Windows\System32\svchost.exe`, `C:\Windows\explorer.exe`, `C:\Windows\System32\services.exe`,
	`C:\at\strip-owner.exe`, `C:\at\v1.2\home-sync.exe`, `C:\at\v1.3\HOME-SYNC.EXE`, `C:\bin\claude.exe`, `C:\Git\bash.exe`,
	`/usr/bin/sh`, `git.exe`, ``, `C:\x\`, `C:\İSTANBUL.exe`, `C:`, `\\NelsonNAS\tools\SvcHost.exe`, `C:\a b\Explorer.EXE`,
}

func pick[T any](r *rand.Rand, from []T) T { return from[r.IntN(len(from))] }

func randomStart(r *rand.Rand, minutes int) cmpStart {
	at := november.Add(time.Duration(r.IntN(minutes*60)) * time.Second)
	if r.IntN(10) == 0 {
		at = at.Add(time.Duration(r.IntN(1000)) * time.Nanosecond)
	}
	return cmpStart{At: at.UnixNano(), PID: uint64(r.IntN(40)), Parent: uint64(r.IntN(40)), Image: pick(r, cmpImages), ParentImage: pick(r, cmpImages)}
}

func launchCase(r *rand.Rand) cmpLaunches {
	var c cmpLaunches
	minutes := pick(r, []int{5, 30, 59, 61, 180, 600})
	for range r.IntN(80) {
		c.Starts = append(c.Starts, randomStart(r, minutes))
	}
	// A busy chain now and then: one parent starting many over a stretch.
	if r.IntN(3) == 0 {
		parent, image := uint64(r.IntN(40)), pick(r, cmpImages)
		for k := range r.IntN(60) {
			at := november.Add(time.Duration(k*r.IntN(120)) * time.Second)
			c.Starts = append(c.Starts, cmpStart{At: at.UnixNano(), PID: uint64(100 + k), Parent: parent, Image: pick(r, cmpImages), ParentImage: image})
		}
	}
	c.Limit = r.IntN(10) - 1
	for _, e := range []string{"claude.exe", "Claude.EXE", "bash.exe", "svchost.exe", "strip-owner.exe", "İstanbul.exe", "child.exe", ""} {
		if r.IntN(5) == 0 {
			c.Exempt = append(c.Exempt, e)
		}
	}
	if r.IntN(3) > 0 {
		table := []cmpStart{}
		for range r.IntN(30) {
			s := randomStart(r, 600)
			s.At = november.Add(-time.Duration(r.IntN(600)) * time.Minute).UnixNano()
			table = append(table, s)
		}
		c.Lookup = &table
	}
	return countCase(c)
}

// fixedLaunchCases are the Go tests' shapes: a long chain, a cycle in the ancestry, a chain
// past 16 steps.
func fixedLaunchCases() []cmpLaunches {
	var out []cmpLaunches
	var chain []cmpStart
	for k := range 120 {
		chain = append(chain, cmpStart{At: november.Add(time.Duration(k) * 30 * time.Second).UnixNano(), PID: uint64(1000 + k), Parent: 7, Image: `C:\go.exe`, ParentImage: `C:\Git\bash.exe`})
	}
	cycle := []cmpStart{
		{At: november.Add(-time.Hour).UnixNano(), PID: 7, Parent: 8, Image: `C:\Git\bash.exe`, ParentImage: `C:\x\a.exe`},
		{At: november.Add(-2 * time.Hour).UnixNano(), PID: 8, Parent: 7, Image: `C:\x\a.exe`, ParentImage: `C:\Git\bash.exe`},
	}
	var deep []cmpStart
	for k := range 20 {
		deep = append(deep, cmpStart{At: november.Add(-time.Duration(k+1) * time.Hour).UnixNano(), PID: uint64(7 + k), Parent: uint64(8 + k), Image: fmt.Sprintf(`C:\x\%d.exe`, k), ParentImage: fmt.Sprintf(`C:\x\%d.exe`, k+1)})
	}
	deep[19].ParentImage = `C:\bin\claude.exe`
	for _, lookup := range []*[]cmpStart{nil, &cycle, &deep, {}} {
		for _, exempt := range [][]string{nil, {"claude.exe"}, {"a.exe"}, {"5.exe"}} {
			out = append(out, countCase(cmpLaunches{Starts: chain, Limit: 10, Exempt: exempt, Lookup: lookup}))
		}
	}
	return out
}

// cmpPCName is PCName over a registration file's text, or none when Text is nil.
type cmpPCName struct {
	Text *string `json:"text"`
	Out  string  `json:"out"`
}

func pcNameCases(t *testing.T, r *rand.Rand) []cmpPCName {
	texts := []string{
		`{"device_id":"d","name":"treadmill","token_url":"u"}`, `{"device_id":"d"}`, `{"name":""}`, `{"NAME":"nelsonpc"}`,
		`{"Name":"a","name":"b"}`, `{"name":1}`, `{"name":null}`, `{"name":"x"} junk`, `{`, ``, `null`, `[]`, `"name"`,
		`{"name":"\u00e9\ud800"}`, "\ufeff{\"name\":\"bom\"}", `{"nAmE":"upstairspc","extra":{"deep":[1,2,{"x":null}]}}`,
		`{"name":"a\nb"}`, `{"name":true,"other":"x"}`, `{"ſame":"x","name":"y"}`, " \t\r\n{\"name\" : \"spaced\"}\n",
		"{\"name\":\"\xff\xfe\"}", `{"name":"x",}`, `{"name":"x"}{"name":"y"}`, `{"name":"x"`, `{"name":[]}`,
	}
	var out []cmpPCName
	out = append(out, pcNameCase(t, nil))
	for _, text := range texts {
		out = append(out, pcNameCase(t, &text))
	}
	pieces := []string{`{`, `}`, `"name"`, `:`, `"x"`, `,`, `1`, `[`, `]`, `null`, ` `, `"NAME"`, `"`, `\`, `true`}
	for range 300 {
		var b strings.Builder
		for range r.IntN(10) {
			b.WriteString(pick(r, pieces))
		}
		text := b.String()
		out = append(out, pcNameCase(t, &text))
	}
	return out
}

func pcNameCase(t *testing.T, text *string) cmpPCName {
	home := t.TempDir()
	if text != nil {
		if err := os.WriteFile(filepath.Join(home, ".romaine-device.json"), []byte(*text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	name, err := PCName(home)
	if err != nil {
		return cmpPCName{text, "error: " + strings.ReplaceAll(err.Error(), home, "<home>")}
	}
	return cmpPCName{text, name}
}

// cmpLogs stands in for wevtutil and tar, as the Go tests' fakeLogs (eventlogs_test.go)
// with more ways to fail: spans is each log's oldest and newest record, record n was
// written n minutes into November, and an export's archive holds the query it was exported
// with. short makes a log's newest-first read land that many records early; fail fails a
// log's export; garbage is what every read of a log answers instead of a record; tarDir
// makes tar leave a folder where the archive should be, so the upload's read fails.
type cmpLogs struct {
	root    string
	spans   map[string][2]uint64
	short   map[string]uint64
	fail    string
	garbage map[string]string
	tarDir  bool
	calls   []string
}

func (f *cmpLogs) run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, strings.ReplaceAll(filepath.Base(name)+" "+strings.Join(args, " "), f.root, "<root>"))
	switch {
	case filepath.Base(name) == "wevtutil.exe" && args[0] == "qe":
		if g, ok := f.garbage[args[1]]; ok {
			return g, nil
		}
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
			return "", fmt.Errorf("unexpected query %s", query)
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
		if f.tarDir {
			return "", os.Mkdir(args[1], 0o755)
		}
		b, err := os.ReadFile(filepath.Join(args[3], args[4]))
		if err != nil {
			return "", err
		}
		return "", os.WriteFile(args[1], b, 0o600)
	}
	return "", fmt.Errorf("unexpected command %s %v", name, args)
}

// cmpFile is a file (or, with Dir, a folder) under the share's root before a scenario.
type cmpFile struct {
	Path string `json:"path"`
	Size int    `json:"size"`
	Dir  bool   `json:"dir,omitempty"`
}

type cmpRun struct {
	Spans     map[string][2]uint64 `json:"spans"`
	Short     map[string]uint64    `json:"short,omitempty"`
	Fail      string               `json:"fail,omitempty"`
	Garbage   map[string]string    `json:"garbage,omitempty"`
	TarDir    bool                 `json:"tarDir,omitempty"`
	Count     string               `json:"count,omitempty"` // "", "ok" or "error"
	KeepBytes int64                `json:"keepBytes"`
	// Go's answers.
	Result  string   `json:"result"`
	Trace   []string `json:"trace"`
	Calls   []string `json:"calls"`
	Share   string   `json:"share"`
	Staging string   `json:"staging"`
}

// cmpScenario is runs of one exporter on one share: Dir is <root>/share/pc, Staging
// <root>/staging, and Now starts at 2026-11-04 12:00 UTC and steps Step minutes a call.
type cmpScenario struct {
	Logs  []string  `json:"logs"`
	Setup []cmpFile `json:"setup"`
	Step  int       `json:"step"`
	Runs  []cmpRun  `json:"runs"`
}

var cmpLogNames = []string{"Security", "System", "Windows PowerShell", "PowerShellCore/Operational", "Application"}

var cmpGarbage = []string{
	"<Event/>", "  \r\n", "<EventRecordID>99999999999999999999</EventRecordID><TimeCreated SystemTime='2026-11-01T00:00:00Z'/>",
	"<TimeCreated SystemTime='2026-13-01T00:00:00Z'/><EventRecordID>5</EventRecordID>",
	"<TimeCreated SystemTime=\"2026-11-01T00:00:00+05:00\"/><EventRecordID>5</EventRecordID>",
	"<TimeCreated SystemTime=''/><TimeCreated SystemTime='2026-11-02T03:04:05.123456789Z'/><EventRecordID></EventRecordID><EventRecordID>7</EventRecordID>",
	"<TimeCreated SystemTime=\"2026-11-01T00:00:00Z'/><EventRecordID>12</EventRecordID>",
	strings.Repeat("é日<x>", 80), "<EventRecordID>8</EventRecordID>", "<TimeCreated SystemTime='x'/>",
}

func scenario(r *rand.Rand, i int) cmpScenario {
	var s cmpScenario
	for _, l := range cmpLogNames {
		if r.IntN(2) == 0 {
			s.Logs = append(s.Logs, l)
		}
	}
	s.Step = pick(r, []int{1, 1, 1, 0, 60, 2000})
	// What the share holds before: archives, leftovers, junk, and now and then a share that
	// isn't what an export expects.
	blocked := ""
	switch r.IntN(12) {
	case 0:
		s.Setup = append(s.Setup, cmpFile{Path: "pc", Size: 5})
		blocked = "pc"
	case 1:
		s.Setup = append(s.Setup, cmpFile{Path: "pc/stray.txt", Size: 3})
	case 2:
		s.Setup = append(s.Setup, cmpFile{Path: "pc/Security", Size: 4})
		blocked = "pc/Security"
	case 3:
		s.Setup = append(s.Setup, cmpFile{Path: "pc/System/20261104T120100Z_1-1.tar.xz", Dir: true})
	}
	for range r.IntN(6) {
		l := Slug(pick(r, cmpLogNames))
		name := pick(r, []string{
			"20261101T000000Z_1-10.tar.xz", "20261103T000000Z_11-20.tar.xz", "20261104T115900Z_4900-5000.tar.xz",
			"20260101T000000Z_1-3.tar.xz", "20261104T000000Z_21-30.tar.xz.partial", "notes.txt",
			"20261399T000000Z_1-2.tar.xz", "20261101T000000Z_1-99999999999999999999.tar.xz", "20261101T000000Z_1-.tar.xz",
			"20261101T000000Z-1-2.tar.xz", "x20261101T000000Z_1-2.tar.xz", "20261101T000000Z_1-2.tar.xz.old",
		})
		path := "pc/" + l + "/" + name
		// Nothing goes under a file the share holds where a folder belongs.
		if blocked != "" && strings.HasPrefix(path, blocked+"/") {
			continue
		}
		s.Setup = append(s.Setup, cmpFile{Path: path, Size: pick(r, []int{0, 10, 100, 1000})})
	}
	spans := map[string][2]uint64{}
	for _, l := range cmpLogNames {
		spans[l] = pick(r, [][2]uint64{{1, 10}, {100, 199}, {4900, 5100}, {0, 0}, {1, 5}, {50, 60}, {1, 1000}})
	}
	for range 1 + r.IntN(4) {
		run := cmpRun{Spans: map[string][2]uint64{}, KeepBytes: pick(r, []int64{1 << 40, 1 << 40, 300, 0, 50})}
		for l, sp := range spans {
			// Each run the log moves on, rolls over, is cleared, or stays.
			switch r.IntN(5) {
			case 0:
				sp[1] += uint64(r.IntN(100))
			case 1:
				sp = [2]uint64{sp[1] + uint64(r.IntN(50)), sp[1] + 50 + uint64(r.IntN(50))}
			case 2:
				sp = [2]uint64{1, uint64(1 + r.IntN(5))}
			}
			if sp[0] > sp[1] {
				sp[0] = sp[1]
			}
			spans[l] = sp
			run.Spans[l] = sp
			if r.IntN(6) == 0 && sp[1] > sp[0] {
				if run.Short == nil {
					run.Short = map[string]uint64{}
				}
				run.Short[l] = uint64(r.IntN(int(sp[1] - sp[0])))
			}
		}
		if r.IntN(6) == 0 {
			run.Fail = pick(r, cmpLogNames)
		}
		if r.IntN(8) == 0 {
			run.Garbage = map[string]string{pick(r, cmpLogNames): pick(r, cmpGarbage)}
		}
		run.TarDir = r.IntN(15) == 0
		run.Count = pick(r, []string{"", "ok", "error", "ok"})
		s.Runs = append(s.Runs, run)
	}
	return s
}

// fixedScenarios are the Go tests' cases, as scenarios.
func fixedScenarios() []cmpScenario {
	sec := func(spans ...[2]uint64) []cmpRun {
		var runs []cmpRun
		for _, sp := range spans {
			runs = append(runs, cmpRun{Spans: map[string][2]uint64{"Security": sp}, KeepBytes: 1 << 40})
		}
		return runs
	}
	return []cmpScenario{
		{Logs: []string{"Security"}, Step: 1, Runs: sec([2]uint64{100, 199}, [2]uint64{150, 260}, [2]uint64{150, 260})},
		{Logs: []string{"Security"}, Step: 1, Runs: sec([2]uint64{1, 10}, [2]uint64{50, 60})},
		{Logs: []string{"Security"}, Step: 1, Runs: sec([2]uint64{1, 1000}, [2]uint64{1, 5}, [2]uint64{1, 8})},
		{Logs: []string{"System"}, Step: 1, Runs: []cmpRun{
			{Spans: map[string][2]uint64{"System": {100, 199}}, Short: map[string]uint64{"System": 50}, KeepBytes: 1 << 40},
			{Spans: map[string][2]uint64{"System": {100, 199}}, Short: map[string]uint64{"System": 50}, KeepBytes: 1 << 40},
			{Spans: map[string][2]uint64{"System": {100, 199}}, KeepBytes: 1 << 40},
		}},
		{Logs: []string{"Security", "System"}, Step: 1, Runs: []cmpRun{
			{Spans: map[string][2]uint64{"Security": {1, 5}, "System": {1, 5}}, Fail: "Security", KeepBytes: 1 << 40},
			{Spans: map[string][2]uint64{"Security": {1, 5}, "System": {1, 5}}, KeepBytes: 1 << 40},
		}},
		{Step: 1, Setup: []cmpFile{
			{Path: "pc/Security/20261101T000000Z_1-10.tar.xz", Size: 100}, {Path: "pc/Security/20261103T000000Z_11-20.tar.xz", Size: 100},
			{Path: "pc/System/20261102T000000Z_1-5.tar.xz", Size: 100}, {Path: "pc/System/20261104T000000Z_6-9.tar.xz", Size: 100},
			{Path: "pc/Application/20260101T000000Z_1-3.tar.xz", Size: 100}, {Path: "pc/Security/20261104T000000Z_21-30.tar.xz.partial", Size: 100},
		}, Runs: []cmpRun{{Spans: map[string][2]uint64{}, KeepBytes: 300}}},
		{Logs: []string{"Security", "System"}, Step: 1, Runs: []cmpRun{
			{Spans: map[string][2]uint64{"Security": {1, 10}, "System": {1, 10}}, Count: "ok", KeepBytes: 1 << 40},
			{Spans: map[string][2]uint64{"Security": {1, 20}, "System": {1, 10}}, Count: "error", KeepBytes: 1 << 40},
		}},
		// Two logs' archives of the same name, pruned one at a time (Go's sort.Slice keeps
		// their folders' order for a handful).
		{Step: 0, Setup: []cmpFile{
			{Path: "pc/Security/20261101T000000Z_1-10.tar.xz", Size: 100}, {Path: "pc/System/20261101T000000Z_1-10.tar.xz", Size: 100},
			{Path: "pc/Security/20261102T000000Z_11-20.tar.xz", Size: 100}, {Path: "pc/System/20261102T000000Z_11-20.tar.xz", Size: 100},
		}, Runs: []cmpRun{{Spans: map[string][2]uint64{}, KeepBytes: 300}}},
	}
}

// listing is a folder's contents: each entry by its slash path, a folder with a trailing
// slash, a file with its size.
func listing(dir string) string {
	var out []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			out = append(out, rel+"/")
			return nil
		}
		info, _ := d.Info()
		out = append(out, fmt.Sprintf("%s=%d", rel, info.Size()))
		return nil
	})
	sort.Strings(out)
	return strings.Join(out, " ")
}

// traceRest is a trace line past its time and PID, which differ from run to run.
func traceRest(line string) string {
	if _, after, ok := strings.Cut(line, " pid="); ok {
		if _, rest, ok := strings.Cut(after, " "); ok {
			return rest
		}
	}
	return line
}

func runScenario(t *testing.T, s cmpScenario) cmpScenario {
	root := t.TempDir()
	for _, f := range s.Setup {
		p := filepath.Join(root, "share", filepath.FromSlash(f.Path))
		must := func(err error) {
			if err != nil {
				t.Fatal(err)
			}
		}
		if f.Dir {
			must(os.MkdirAll(p, 0o755))
			continue
		}
		must(os.MkdirAll(filepath.Dir(p), 0o755))
		must(os.WriteFile(p, make([]byte, f.Size), 0o644))
	}
	staging := filepath.Join(root, "staging")
	if err := os.MkdirAll(staging, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := &cmpLogs{root: root}
	var trace bytes.Buffer
	x := Exporter{Dir: filepath.Join(root, "share", "pc"), Staging: staging, Run: fake.run, Log: logline.New(&trace)}
	for _, l := range s.Logs {
		x.Logs = append(x.Logs, Log{Name: l})
	}
	moment := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	x.Now = func() time.Time { moment = moment.Add(time.Duration(s.Step) * time.Minute); return moment }
	for i, run := range s.Runs {
		fake.spans, fake.short, fake.fail, fake.garbage, fake.tarDir, fake.calls = run.Spans, run.Short, run.Fail, run.Garbage, run.TarDir, nil
		x.KeepBytes = run.KeepBytes
		x.Count = nil
		switch run.Count {
		case "ok":
			x.Count = func(evtx string) ([]Launches, error) {
				b, err := os.ReadFile(evtx)
				return []Launches{{Program: "busy.exe", Count: len(b), From: "2026-11-01T00:00:00Z"}}, err
			}
		case "error":
			x.Count = func(string) ([]Launches, error) { return nil, errors.New("no starts") }
		}
		trace.Reset()
		res := x.Export()
		b, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		run.Result = strings.ReplaceAll(string(b), strings.ReplaceAll(root, `\`, `\\`), "<root>")
		run.Trace = []string{}
		for _, line := range strings.Split(strings.TrimSuffix(trace.String(), "\n"), "\n") {
			if line != "" {
				run.Trace = append(run.Trace, traceRest(line))
			}
		}
		run.Calls = fake.calls
		run.Share = listing(filepath.Join(root, "share"))
		run.Staging = listing(staging)
		s.Runs[i] = run
	}
	return s
}
