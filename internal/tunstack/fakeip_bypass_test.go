package tunstack

import "testing"

// Reserved (always-on) bypass patterns must never match names a website can choose under its own
// registrable domain: a match forces physical DNS + a direct host route and exposes the real IP.
func TestReservedBypassRejectsSiteControlledNames(t *testing.T) {
	fp := NewFakeIPPool(64)
	fp.SetBlockStunBypass(true) // isolate the reserved list from the (toggleable) STUN patterns

	mustNotBypass := []string{
		"time.tracker.evil-site.com",
		"time.evil-site.com",
		"ntp.evil-site.com",
		"ntp.x.evil-site.com",
		"time.foo.gov",
		"time.a.b.edu.cn",
		"time.x.evil.apple.com.evil-site.com",
		"xbox.a.b.microsoft.com",
		"time1.evil.google.com",
		"windows.com",
		"evil-time.windows.com.evil-site.com",
	}
	for _, dom := range mustNotBypass {
		if fp.ShouldBypass(dom) {
			t.Errorf("reserved bypass must not match site-controlled %q", dom)
		}
	}

	mustBypass := []string{
		"time.windows.com",
		"time.apple.com",
		"time.euro.apple.com",
		"time-ios.apple.com",
		"time.google.com",
		"time3.google.com",
		"time.facebook.com",
		"time.cloudflare.com",
		"time.nist.gov",
		"time-a-g.nist.gov",
		"time.tsinghua.edu.cn",
		"ntp.aliyun.com",
		"ntp3.aliyun.com",
		"ntp.tencent.com",
		"ntp.ntsc.ac.cn",
		"cn.ntp.org.cn",
		"0.pool.ntp.org",
		"xbox.ipv6.microsoft.com",
		"www.msftconnecttest.com",
		"captive.apple.com",
		"a.b.local",
		"printer.lan",
	}
	for _, dom := range mustBypass {
		if !fp.ShouldBypass(dom) {
			t.Errorf("expected reserved %q to bypass Fake-IP", dom)
		}
	}
}

func TestMatchLabelPattern(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"*.local", "a.local", true},
		{"*.local", "a.b.local", true},
		{"*.local", "local", false},
		{"dev.*.internal.net", "dev.api.internal.net", true},
		{"dev.*.internal.net", "dev.x.evil.internal.net", false},
		{"time*.google.com", "time.google.com", true},
		{"time*.google.com", "time4.google.com", true},
		{"time*.google.com", "time.x.google.com", false},
		{"time.*.edu.cn", "time.pku.edu.cn", true},
		{"time.*.edu.cn", "time.a.b.edu.cn", false},
	}
	for _, c := range cases {
		if got := matchLabelPattern(c.pattern, c.host); got != c.want {
			t.Errorf("matchLabelPattern(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}
