//go:build windows && !wintun_embed

package wintun

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// EnsureDLL locates wintun.dll next to the executable or in SecureBinDir and verifies its SHA-256.
func EnsureDLL() (string, error) {
	candidates := []string{filepath.Join(SecureBinDir(), "wintun.dll")}
	if exe, err := os.Executable(); err == nil && exe != "" {
		candidates = append([]string{filepath.Join(filepath.Dir(exe), "wintun.dll")}, candidates...)
	}
	for _, cand := range candidates {
		raw, err := os.ReadFile(cand)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		if strings.EqualFold(hex.EncodeToString(sum[:]), ExpectedWintunAMD64SHA256) {
			return cand, nil
		}
		return "", fmt.Errorf("wintun: %s sha256 mismatch", cand)
	}
	return "", fmt.Errorf("wintun.dll not found (build with -tags wintun_embed after running scripts/fetch_wintun.go)")
}
