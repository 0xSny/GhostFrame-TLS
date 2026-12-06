//go:build windows && wintun_embed

package wintun

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

//go:embed wintun_amd64.zlib
var embeddedWintunZlib []byte

// EnsureDLL extracts and SHA-256-verifies the embedded official wintun.dll
// into a privileged directory (%ProgramData%\KestrelMax\bin\wintun.dll).
func EnsureDLL() (string, error) {
	targetDir := SecureBinDir()
	if err := ensureSecureDir(targetDir); err != nil {
		return "", fmt.Errorf("wintun: secure dir: %w", err)
	}
	dllPath := filepath.Join(targetDir, "wintun.dll")

	if existing, err := os.ReadFile(dllPath); err == nil {
		sum := sha256.Sum256(existing)
		if strings.EqualFold(hex.EncodeToString(sum[:]), ExpectedWintunAMD64SHA256) {
			return dllPath, nil
		}
	}

	zr, err := zlib.NewReader(bytes.NewReader(embeddedWintunZlib))
	if err != nil {
		return "", fmt.Errorf("wintun: zlib open: %w", err)
	}
	defer zr.Close()

	raw, err := io.ReadAll(io.LimitReader(zr, 8<<20))
	if err != nil {
		return "", fmt.Errorf("wintun: zlib read: %w", err)
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, ExpectedWintunAMD64SHA256) {
		return "", fmt.Errorf("wintun: embedded dll sha256 mismatch: %s", got)
	}

	tmp := dllPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return "", fmt.Errorf("wintun: write dll: %w", err)
	}
	if err := os.Rename(tmp, dllPath); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("wintun: rename dll: %w", err)
	}
	return dllPath, nil
}
