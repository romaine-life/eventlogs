package eventlogs

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The share's own account, not the logon's NAS credential.
const account = "event-logs"

type netResource struct {
	Scope, Type, DisplayType, Usage uint32
	Local, Remote, Comment, Provide *uint16
}

// Connect signs in to the share for this process's logon. The share is named by the
// NAS's other host name because Windows allows one account per server name in a
// logon, and \\NelsonNAS already has the logon's.
func Connect(share, password string) (func(), error) {
	mpr := windows.NewLazySystemDLL("mpr.dll")
	remote, err := windows.UTF16PtrFromString(share)
	if err != nil {
		return nil, err
	}
	cancel := func() { mpr.NewProc("WNetCancelConnection2W").Call(uintptr(unsafe.Pointer(remote)), 0, 1) }
	cancel()
	secret, err := windows.UTF16PtrFromString(password)
	if err != nil {
		return nil, err
	}
	user, err := windows.UTF16PtrFromString(account)
	if err != nil {
		return nil, err
	}
	const diskResource = 1
	n := netResource{Type: diskResource, Remote: remote}
	code, _, _ := mpr.NewProc("WNetAddConnection2W").Call(uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(secret)), uintptr(unsafe.Pointer(user)), 0)
	if code != 0 {
		return nil, fmt.Errorf("connecting to %s: %w", share, syscall.Errno(code))
	}
	return cancel, nil
}

// PrepareStaging is the folder an export waits in, readable only by administrators.
func PrepareStaging() (string, error) {
	dir := filepath.Join(os.Getenv("ProgramData"), "at-home", "event-logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return "", err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return "", err
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return "", fmt.Errorf("protecting %s: %w", dir, err)
	}
	ClearStaging(dir)
	return dir, nil
}

// ClearStaging removes what a run, this one or a crashed one, left behind.
func ClearStaging(dir string) {
	left, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range left {
		os.Remove(f)
	}
}

// Command runs a program with no console window: this runs behind whatever he's doing.
func Command(name string, args ...string) (string, error) {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := c.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", filepath.Base(name), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// StayAwake holds off sleep for the calling thread's life, so a PC that woke for a
// moment finishes the export it started.
func StayAwake() {
	const continuous, systemRequired = 0x80000000, 0x00000001
	windows.NewLazySystemDLL("kernel32.dll").NewProc("SetThreadExecutionState").Call(continuous | systemRequired)
}

// LaunchCounter reads an exported Security log's process starts, for Exporter.Count.
func LaunchCounter(limit int, exempt []string) func(evtx string) ([]Launches, error) {
	return func(evtx string) ([]Launches, error) {
		starts, err := ReadStarts(evtx)
		if err != nil {
			return nil, err
		}
		return CountLaunches(starts, limit, exempt, LiveAncestry()), nil
	}
}
