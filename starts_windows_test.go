package eventlogs

import (
	"os"
	"strings"
	"testing"
	"time"
)

// The live walk finds this test's own process and its parent, and refuses a start
// time from before the process existed.
func TestLiveAncestryFindsRunningProcesses(t *testing.T) {
	lookup := LiveAncestry()
	s, ok := lookup(uint64(os.Getpid()), time.Now().Add(time.Minute))
	if !ok || !strings.HasSuffix(strings.ToLower(s.Image), ".test.exe") || s.Parent != uint64(os.Getppid()) || s.ParentImage == "" {
		t.Fatalf("got %+v, %v, want this test and its parent", s, ok)
	}
	if _, ok := lookup(uint64(os.Getpid()), s.At.Add(-time.Second)); ok {
		t.Fatal("found a process started after the time asked about")
	}
}
