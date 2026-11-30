package eventlogs

import (
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Launches is a program that started more processes in an hour than LaunchLimit.
type Launches struct {
	Program string `json:"program"`
	Count   int    `json:"count"`
	From    string `json:"from"`
}

// LaunchLimit is the most processes one program may start, itself or through what it
// starts, in any hour of an export.
var LaunchLimit = 1000

// Start is one process creation record (Security event 4688).
type Start struct {
	At                 time.Time
	PID, Parent        uint64
	Image, ParentImage string
}

// hosts start other programs on their behalf: a service, a scheduled task, an app
// opened from the desktop. What a host starts counts as a program of its own.
var hosts = map[string]bool{"svchost.exe": true, "services.exe": true, "explorer.exe": true}

func base(image string) string {
	return strings.ToLower(filepath.Base(strings.ReplaceAll(image, `\`, "/")))
}

// resident is how long a process must go on starting others to count as a program of
// its own rather than a step of whatever started it.
const resident = 10 * time.Minute

// Ancestry finds the start of process pid before a time, for a program whose own
// start came before the records; false when it can't be found.
type Ancestry func(pid uint64, before time.Time) (Start, bool)

// CountLaunches returns each program that started more than limit processes in an
// hour, with its busiest hour. A launch counts against the program its chain belongs
// to: the nearest ancestor that started before the records, was started by a host, or
// went on starting processes for longer than resident. So git started by sh started by
// strip-owner counts against strip-owner, a scheduled task is reported by name and not
// as svchost, and what strip-owner starts after home-sync restarts it is still
// strip-owner's. Programs are named by file name, so releases in versioned folders are
// one program. Programs in exempt are never reported, nor is anything they started:
// before reporting a chain whose top started before the records, lookup follows it up.
func CountLaunches(starts []Start, limit int, exempt []string, lookup Ancestry) []Launches {
	sort.SliceStable(starts, func(i, j int) bool { return starts[i].At.Before(starts[j].At) })

	// Each start's parent within the records, by index, and how long its subtree went
	// on starting processes. A PID names the latest process started with it.
	latest := map[uint64]int{}
	parent := make([]int, len(starts))
	last := make([]time.Time, len(starts))
	for i, s := range starts {
		parent[i] = -1
		if p, ok := latest[s.Parent]; ok {
			parent[i] = p
		}
		latest[s.PID] = i
		last[i] = s.At
	}
	for i := len(starts) - 1; i >= 0; i-- {
		if p := parent[i]; p >= 0 && last[i].After(last[p]) {
			last[p] = last[i]
		}
	}

	skip := map[string]bool{}
	for _, name := range exempt {
		skip[strings.ToLower(name)] = true
	}
	// owner is the program each start's own children count against, and origin the
	// process outside the records its chain hangs from, or none.
	type outside struct {
		pid    uint64
		before time.Time
	}
	owner := make([]string, len(starts))
	origin := make([]*outside, len(starts))
	tops := map[uint64]*outside{}
	times := map[string]map[*outside][]time.Time{}
	for i, s := range starts {
		var program string
		var from *outside
		switch p := parent[i]; {
		case p >= 0:
			program, from = owner[p], origin[p]
		case hosts[base(s.ParentImage)]:
			program = base(s.Image)
		default:
			program = base(s.ParentImage)
			if from = tops[s.Parent]; from == nil {
				from = &outside{pid: s.Parent, before: s.At}
				tops[s.Parent] = from
			}
		}
		if times[program] == nil {
			times[program] = map[*outside][]time.Time{}
		}
		times[program][from] = append(times[program][from], s.At)
		owner[i], origin[i] = program, from
		image := base(s.Image)
		if !skip[program] && !hosts[image] && (skip[image] || last[i].Sub(s.At) > resident) {
			owner[i], origin[i] = image, nil
		}
	}

	exempted := func(o *outside) bool {
		pid, before := o.pid, o.before
		for range 16 {
			s, ok := lookup(pid, before)
			if !ok || hosts[base(s.ParentImage)] {
				return false
			}
			if skip[base(s.ParentImage)] {
				return true
			}
			pid, before = s.Parent, s.At
		}
		return false
	}
	var out []Launches
	for program, chains := range times {
		if skip[program] {
			continue
		}
		count, from := busiestHour(merge(chains))
		if count > limit && lookup != nil {
			for o := range chains {
				if o != nil && exempted(o) {
					delete(chains, o)
				}
			}
			count, from = busiestHour(merge(chains))
		}
		if count > limit {
			out = append(out, Launches{Program: program, Count: count, From: from.UTC().Format(time.RFC3339)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

func merge[K comparable](chains map[K][]time.Time) []time.Time {
	var all []time.Time
	for _, at := range chains {
		all = append(all, at...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Before(all[j]) })
	return all
}

// busiestHour is the most times in any hour, and where that hour starts. at is sorted.
func busiestHour(at []time.Time) (int, time.Time) {
	best, from, j := 0, time.Time{}, 0
	for i := range at {
		for at[i].Sub(at[j]) >= time.Hour {
			j++
		}
		if n := i - j + 1; n > best {
			best, from = n, at[j]
		}
	}
	return best, from
}
