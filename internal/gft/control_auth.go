package gft

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// TunnelControlAuthHeader carries the PSK-authenticated timestamped HMAC for
// tunnel-only server control endpoints (e.g. gft.internal.panel/_ksl/rotate-sni).
const TunnelControlAuthHeader = "X-Kestrel-Auth"

const tunnelControlSkewSec = 60

func computeTunnelControlMAC(psk []byte, action, arg, tsStr string) []byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("ksl-ctrl-v1:"))
	mac.Write([]byte(action))
	mac.Write([]byte(":"))
	mac.Write([]byte(tsStr))
	mac.Write([]byte(":"))
	mac.Write([]byte(arg))
	return mac.Sum(nil)
}

// SignTunnelControlAuth creates a timestamped HMAC-SHA256 token bound to PSK, action, and arg.
func SignTunnelControlAuth(psk []byte, action, arg string, now time.Time) string {
	tsStr := strconv.FormatInt(now.Unix(), 10)
	sum := computeTunnelControlMAC(psk, action, arg, tsStr)
	return tsStr + "." + hex.EncodeToString(sum)
}

// VerifyTunnelControlAuth validates a TunnelControlAuthHeader token against PSK, action, arg, and ±60s clock skew.
func VerifyTunnelControlAuth(psk []byte, action, arg, header string, now time.Time) bool {
	if len(psk) < 16 {
		return false
	}
	parts := strings.Split(strings.TrimSpace(header), ".")
	if len(parts) != 2 {
		return false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	diff := now.Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > tunnelControlSkewSec {
		return false
	}
	gotMAC, err := hex.DecodeString(parts[1])
	if err != nil || len(gotMAC) != sha256.Size {
		return false
	}
	wantMAC := computeTunnelControlMAC(psk, action, arg, parts[0])
	return subtle.ConstantTimeCompare(gotMAC, wantMAC) == 1
}
