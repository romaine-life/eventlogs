package eventlogs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPCNameIsTheDeviceRegistrations(t *testing.T) {
	home := t.TempDir()
	if _, err := PCName(home); err == nil {
		t.Fatal("an unregistered PC has no name")
	}
	file := filepath.Join(home, ".romaine-device.json")
	os.WriteFile(file, []byte(`{"device_id":"d","name":"treadmill","token_url":"u"}`), 0o644)
	if got, err := PCName(home); err != nil || got != "treadmill" {
		t.Fatalf("PCName = %q, %v; want treadmill", got, err)
	}
	os.WriteFile(file, []byte(`{"device_id":"d"}`), 0o644)
	if _, err := PCName(home); err == nil {
		t.Fatal("a registration without a name is no name")
	}
}
