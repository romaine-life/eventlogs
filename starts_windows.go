package eventlogs

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wevtapi                = windows.NewLazySystemDLL("wevtapi.dll")
	evtQuery               = wevtapi.NewProc("EvtQuery")
	evtNext                = wevtapi.NewProc("EvtNext")
	evtCreateRenderContext = wevtapi.NewProc("EvtCreateRenderContext")
	evtRender              = wevtapi.NewProc("EvtRender")
	evtClose               = wevtapi.NewProc("EvtClose")
)

// The values ReadStarts renders from each record, in this order.
var startPaths = []string{
	"Event/System/TimeCreated/@SystemTime",
	"Event/EventData/Data[@Name='NewProcessId']",
	"Event/EventData/Data[@Name='NewProcessName']",
	"Event/EventData/Data[@Name='ProcessId']",
	"Event/EventData/Data[@Name='ParentProcessName']",
}

// evtVariant is EVT_VARIANT: an 8-byte value, a count and a type.
type evtVariant struct {
	value uint64
	count uint32
	typ   uint32
}

const (
	evtVarString   = 1
	evtVarUInt64   = 10
	evtVarFileTime = 17
	evtVarHexInt64 = 21
)

// ReadStarts reads an exported .evtx's process creation records through the Windows
// event log API, rendering only the five values a count needs.
func ReadStarts(evtx string) ([]Start, error) {
	const filePath, forward = 0x2, 0x100
	return queryStarts(evtx, filePath|forward, "*[System[EventID=4688]]")
}

// LiveAncestry is the Ancestry of the processes running now: a chain whose top started
// before the records is followed up while each process in it is still running, which
// the programs that start others for hours are.
func LiveAncestry() Ancestry {
	running := map[uint32]windows.ProcessEntry32{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return func(uint64, time.Time) (Start, bool) { return Start{}, false }
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		running[e.ProcessID] = e
	}
	return func(pid uint64, before time.Time) (Start, bool) {
		e, ok := running[uint32(pid)]
		if !ok {
			return Start{}, false
		}
		started, ok := startTime(e.ProcessID)
		if !ok || !started.Before(before) {
			// Gone, or a newer process that reused the PID.
			return Start{}, false
		}
		s := Start{At: started, PID: pid, Parent: uint64(e.ParentProcessID), Image: windows.UTF16ToString(e.ExeFile[:])}
		if p, ok := running[e.ParentProcessID]; ok {
			s.ParentImage = windows.UTF16ToString(p.ExeFile[:])
		}
		return s, true
	}
}

func startTime(pid uint32) (time.Time, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return time.Time{}, false
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil {
		return time.Time{}, false
	}
	return time.Unix(0, created.Nanoseconds()), true
}

// queryStarts renders the process starts a query finds.
func queryStarts(source string, flags uintptr, xpath string) ([]Start, error) {
	path, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return nil, err
	}
	query, err := windows.UTF16PtrFromString(xpath)
	if err != nil {
		return nil, err
	}
	results, _, err := evtQuery.Call(0, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(query)), flags)
	if results == 0 {
		return nil, fmt.Errorf("opening %s: %w", source, err)
	}
	defer evtClose.Call(results)

	var paths []*uint16
	for _, p := range startPaths {
		u, err := windows.UTF16PtrFromString(p)
		if err != nil {
			return nil, err
		}
		paths = append(paths, u)
	}
	const renderValues = 0
	context, _, err := evtCreateRenderContext.Call(uintptr(len(paths)), uintptr(unsafe.Pointer(&paths[0])), renderValues)
	if context == 0 {
		return nil, fmt.Errorf("render context: %w", err)
	}
	defer evtClose.Call(context)

	var starts []Start
	events := make([]uintptr, 512)
	buf := make([]byte, 64<<10)
	batch := len(events)
	for {
		var returned uint32
		ok, _, err := evtNext.Call(results, uintptr(batch), uintptr(unsafe.Pointer(&events[0])), windows.INFINITE, 0, uintptr(unsafe.Pointer(&returned)))
		if ok == 0 {
			switch {
			case errors.Is(err, windows.ERROR_NO_MORE_ITEMS):
				return starts, nil
			case errors.Is(err, windows.RPC_S_INVALID_BOUND) && batch > 1:
				// A batch too large for one reply; the same records come in smaller ones.
				batch /= 2
				continue
			}
			return nil, fmt.Errorf("reading %s: %w", source, err)
		}
		for _, h := range events[:returned] {
			s, err := renderStart(context, h, &buf)
			evtClose.Call(h)
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", source, err)
			}
			if s.PID != 0 && s.ParentImage != "" {
				starts = append(starts, s)
			}
		}
	}
}

func renderStart(context, event uintptr, buf *[]byte) (Start, error) {
	var used, count uint32
	for {
		ok, _, err := evtRender.Call(context, event, 0, uintptr(len(*buf)), uintptr(unsafe.Pointer(&(*buf)[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
		if ok != 0 {
			break
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return Start{}, err
		}
		*buf = make([]byte, used)
	}
	if int(count) < len(startPaths) {
		return Start{}, fmt.Errorf("rendered %d values, want %d", count, len(startPaths))
	}
	v := unsafe.Slice((*evtVariant)(unsafe.Pointer(&(*buf)[0])), count)
	var s Start
	if v[0].typ == evtVarFileTime {
		ft := windows.Filetime{LowDateTime: uint32(v[0].value), HighDateTime: uint32(v[0].value >> 32)}
		s.At = time.Unix(0, ft.Nanoseconds())
	}
	s.PID = integer(v[1])
	s.Image = text(&v[2])
	s.Parent = integer(v[3])
	s.ParentImage = text(&v[4])
	return s, nil
}

func integer(v evtVariant) uint64 {
	if v.typ == evtVarHexInt64 || v.typ == evtVarUInt64 {
		return v.value
	}
	return 0
}

// text reads a string value, whose 8 bytes are a pointer into the render buffer.
func text(v *evtVariant) string {
	if v.typ != evtVarString || v.value == 0 {
		return ""
	}
	return windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&v.value)))
}
