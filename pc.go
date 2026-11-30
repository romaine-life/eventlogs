package eventlogs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// PCName is this PC's house name, the name in ~\.romaine-device.json that its
// registration with auth.romaine.life wrote: what home-sync calls the PC and passed as
// --pc. A task that ships in the release's manifest names no PC (AHT-231), and the
// computer name isn't it (treadmill's is DESKTOP-RRTRPMT), so event-logs reads it here.
func PCName(home string) (string, error) {
	file := filepath.Join(home, ".romaine-device.json")
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	var reg struct{ Name string }
	if err := json.Unmarshal(b, &reg); err != nil {
		return "", fmt.Errorf("%s: %w", file, err)
	}
	if reg.Name == "" {
		return "", fmt.Errorf("%s names no PC", file)
	}
	return reg.Name, nil
}
