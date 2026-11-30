package eventlogs

import (
	"strings"
	"testing"
	"time"
)

// starts builds process creation records: each is {minute, pid, parent pid, parent
// image}, and every new process is child.exe.
func starts(records ...[4]any) []Start {
	var out []Start
	for _, r := range records {
		out = append(out, Start{At: november.Add(time.Duration(r[0].(int)) * time.Minute), PID: uint64(r[1].(int)), Parent: uint64(r[2].(int)), Image: `C:\x\child.exe`, ParentImage: r[3].(string)})
	}
	return out
}

// A chain counts against the program that started it, and only an hour's worth counts.
func TestCountLaunchesChains(t *testing.T) {
	const owner, sh = `C:\Program Files\at-home\strip-owner.exe`, `C:\Program Files\Git\usr\bin\sh.exe`
	var records [][4]any
	pid := 100
	for minute := 0; minute < 90; minute++ {
		// strip-owner starts sh, which starts git: two launches a minute against strip-owner.
		records = append(records, [4]any{minute, pid, 10, owner}, [4]any{minute, pid + 1, pid, sh})
		pid += 2
	}
	got := CountLaunches(starts(records...), 100, nil, nil)
	if len(got) != 1 || got[0].Program != "strip-owner.exe" || got[0].Count != 120 {
		t.Fatalf("got %+v, want strip-owner with 120 in its busiest hour", got)
	}
	if got[0].From != november.Format(time.RFC3339) {
		t.Fatalf("busiest hour from %s, want %s", got[0].From, november.Format(time.RFC3339))
	}
}

// Under the limit, or exempt by file name, is not reported.
func TestCountLaunchesLimitAndExempt(t *testing.T) {
	const claude = `C:\Users\Nelson\.local\bin\claude.exe`
	var records [][4]any
	for i := 0; i < 50; i++ {
		records = append(records, [4]any{i, 1000 + i, 20, claude}, [4]any{i, 2000 + i, 30, `C:\quiet.exe`})
	}
	got := CountLaunches(starts(records...), 40, []string{"Claude.exe"}, nil)
	if len(got) != 1 || !strings.HasSuffix(got[0].Program, "quiet.exe") {
		t.Fatalf("got %+v, want only quiet.exe", got)
	}
	if got := CountLaunches(starts(records...), 50, nil, nil); len(got) != 0 {
		t.Fatalf("got %+v at a limit of 50, want nothing", got)
	}
}

// What a service host starts counts as its own program, its own start included.
func TestCountLaunchesHostsStartPrograms(t *testing.T) {
	const svchost = `C:\Windows\System32\svchost.exe`
	var records [][4]any
	for i := 0; i < 30; i++ {
		// svchost starts child.exe (the fixture's image), which starts one more.
		records = append(records, [4]any{i, 5000 + 2*i, 4, svchost}, [4]any{i, 5001 + 2*i, 5000 + 2*i, `C:\x\child.exe`})
	}
	got := CountLaunches(starts(records...), 10, nil, nil)
	if len(got) != 1 || got[0].Program != "child.exe" || got[0].Count != 60 {
		t.Fatalf("got %+v, want child.exe with 60 and nothing against svchost", got)
	}
}

// A program restarted inside the records keeps its own launches once it has gone on
// starting processes past resident; a run that ends sooner is a step of its starter.
func TestCountLaunchesResidentProgramsKeepTheirLaunches(t *testing.T) {
	const homeSync, owner = `C:\at\home-sync.exe`, `C:\at\strip-owner.exe`
	records := []Start{
		// home-sync, started before the records, starts git and then a new strip-owner.
		{At: november, PID: 10, Parent: 1, Image: `C:\git.exe`, ParentImage: homeSync},
		{At: november, PID: 11, Parent: 1, Image: owner, ParentImage: homeSync},
	}
	for minute := 1; minute <= 30; minute++ {
		records = append(records, Start{At: november.Add(time.Duration(minute) * time.Minute), PID: uint64(100 + minute), Parent: 11, Image: `C:\git.exe`, ParentImage: owner})
	}
	got := map[string]int{}
	for _, l := range CountLaunches(records, 0, nil, nil) {
		got[l.Program] = l.Count
	}
	if got["strip-owner.exe"] != 30 || got["home-sync.exe"] != 2 {
		t.Fatalf("got %v, want strip-owner.exe 30 and home-sync.exe 2", got)
	}
}

// A long-running command inside an exempt program's chain stays exempt.
func TestCountLaunchesExemptChainsStayExempt(t *testing.T) {
	const claude, bash = `C:\bin\claude.exe`, `C:\Git\bash.exe`
	records := []Start{{At: november, PID: 20, Parent: 1, Image: bash, ParentImage: claude}}
	for minute := 1; minute <= 30; minute++ {
		records = append(records, Start{At: november.Add(time.Duration(minute) * time.Minute), PID: uint64(200 + minute), Parent: 20, Image: `C:\go.exe`, ParentImage: bash})
	}
	if got := CountLaunches(records, 0, []string{"claude.exe"}, nil); len(got) != 0 {
		t.Fatalf("got %+v, want nothing from inside claude's chain", got)
	}
}

func TestCountLaunchesExemptProgramStartsWithinRecords(t *testing.T) {
	for _, program := range []string{"claude.exe", "codex.exe", "forgejo-runner.exe"} {
		for _, minutes := range []int{3, 30} {
			t.Run(program+"/"+(time.Duration(minutes)*time.Minute).String(), func(t *testing.T) {
				const harness = `C:\at\at-claude.exe`
				records := []Start{
					{At: november, PID: 20, Parent: 1, Image: `C:\bin\` + program, ParentImage: harness},
					{At: november, PID: 21, Parent: 20, Image: `C:\bin\bash.exe`, ParentImage: program},
				}
				for minute := 1; minute <= minutes; minute++ {
					records = append(records, Start{At: november.Add(time.Duration(minute) * time.Minute), PID: uint64(200 + minute), Parent: 21, Image: `C:\go.exe`, ParentImage: `C:\bin\bash.exe`})
				}
				// Its starter's other work still counts, including starting the session.
				records = append(records, Start{At: november.Add(time.Minute), PID: 22, Parent: 1, Image: `C:\tmux.exe`, ParentImage: harness})
				got := CountLaunches(records, 0, []string{program}, nil)
				if len(got) != 1 || got[0].Program != "at-claude.exe" || got[0].Count != 2 {
					t.Fatalf("got %+v, want only the session start and tmux charged to at-claude", got)
				}
			})
		}
	}
}

// A chain whose top started before the records is followed up the log before it is
// reported, and dropped when an exempt program started it.
func TestCountLaunchesLooksUpChainsFromBeforeTheRecords(t *testing.T) {
	const bash = `C:\Git\bash.exe`
	var records []Start
	for minute := 0; minute < 30; minute++ {
		records = append(records, Start{At: november.Add(time.Duration(minute) * time.Minute), PID: uint64(300 + minute), Parent: 30, Image: `C:\go.exe`, ParentImage: bash})
	}
	earlier := map[uint64]Start{30: {At: november.Add(-2 * time.Hour), PID: 30, Parent: 3, Image: bash, ParentImage: `C:\bin\claude.exe`}}
	lookup := func(pid uint64, before time.Time) (Start, bool) {
		s, ok := earlier[pid]
		return s, ok && s.At.Before(before)
	}
	if got := CountLaunches(records, 10, []string{"claude.exe"}, lookup); len(got) != 0 {
		t.Fatalf("got %+v, want bash dropped as claude's", got)
	}
	if got := CountLaunches(records, 10, []string{"claude.exe"}, func(uint64, time.Time) (Start, bool) { return Start{}, false }); len(got) != 1 || got[0].Program != "bash.exe" {
		t.Fatalf("got %+v, want bash reported when its start is gone", got)
	}
}
