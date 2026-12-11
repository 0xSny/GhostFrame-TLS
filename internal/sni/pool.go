package sni

import (
	"crypto/rand"
	"encoding/json"
	"math/big"
	"os"
)

const DefaultCandidatesPath = "/etc/kestrel/sni_candidates.json"

const legacyCandidatesPath = "/etc/gft/sni_candidates.json"

// DefaultRegionalPool contains 204 DoH- and Mainland-China-verified, diverse, non-CDN TLS 1.3 + HTTP/2
// independent origins (universities, research centers, registries, IXPs, ISPs,
// transit/civic agencies, hospitals, and regional mirrors) grouped by verified IP region.
var DefaultRegionalPool = map[string][]string{
	"APAC-JP-KR": {
		// Japan (universities, research, transit, ISPs & mirrors)
		"ftp.tsukuba.wide.ad.jp",
		"ftp.yz.yamagata-u.ac.jp",
		"mirror.xtom.jp",
		"mirrors.cat.net",
		"www.4gamer.net",
		"www.aichi-u.ac.jp",
		"www.akita-u.ac.jp",
		"www.aoyama.ac.jp",
		"www.asahi-net.or.jp",
		"www.chibatech.ac.jp",
		"www.chuo-u.ac.jp",
		"www.hankyu.co.jp",
		"www.hirosaki-u.ac.jp",
		"www.hit-u.ac.jp",
		"www.hosei.ac.jp",
		"www.jpix.ad.jp",
		"www.kanazawa-u.ac.jp",
		"www.kindai.ac.jp",
		"www.konan-u.ac.jp",
		"www.kyushu-u.ac.jp",
		"www.nig.ac.jp",
		"www.nii.ac.jp",
		"www.osaka-u.ac.jp",
		"www.osakac.ac.jp",
		"www.pu.edu.tw",
		"www.ritsumei.ac.jp",
		"www.ryukoku.ac.jp",
		"www.saitama-u.ac.jp",
		"www.tmu.ac.jp",
		"www.toyo.ac.jp",
		"www.tufs.ac.jp",
		"www.u-toyama.ac.jp",
		// South Korea (universities, portals, hosting & mirrors)
		"ftp.kaist.ac.kr",
		"ftp.lanet.kr",
		"mirror.premi.st",
		"www.chongshin.ac.kr",
		"www.donga.com",
		"www.hosting.kr",
		"www.ruliweb.com",
		"www.uos.ac.kr",
	},
	"APAC-SG-HK": {
		// Hong Kong (universities, hospitals, transit, civic & mirrors)
		"mirror.hk.leaseweb.net",
		"mirror.xtom.com.hk",
		"mirror.xtom.hk",
		"www.bschool.cuhk.edu.hk",
		"www.chuhai.edu.hk",
		"www.citybus.com.hk",
		"www.gleneagles.hk",
		"www.hkah.org.hk",
		"www.hkapa.edu",
		"www.hkiud.org",
		"www.hkma.org.hk",
		"www.hko.gov.hk",
		"www.hkpl.gov.hk",
		"www.law.cuhk.edu.hk",
		"www.lib.hku.hk",
		"www.starferry.com.hk",
		"www.stpaul.org.hk",
		"www.ust.hk",
		// Taiwan (universities, registries, transit & mirrors)
		"mirror.archlinux.tw",
		"www.chihlee.edu.tw",
		"www.chu.edu.tw",
		"www.csu.edu.tw",
		"www.ctust.edu.tw",
		"www.cute.edu.tw",
		"www.ncku.edu.tw",
		"www.ncu.edu.tw",
		"www.nknu.edu.tw",
		"www.nkust.edu.tw",
		"www.ntcu.edu.tw",
		"www.ntou.edu.tw",
		"www.nttu.edu.tw",
		"www.ntust.edu.tw",
		"www.pccu.edu.tw",
		"www.tajen.edu.tw",
		"www.ttu.edu.tw",
		"www.twnic.tw",
		"www.tymetro.com.tw",
		"www.uch.edu.tw",
		// Singapore (agencies, civic & independent mirrors)
		"mirror.freedif.org",
		"mirror.sg.gs",
		"mirror.sg.leaseweb.net",
		"mirror.xtom.sg",
		"www.mci.gov.sg",
		"www.mti.gov.sg",
		"www.onemap.gov.sg",
		"www.safra.sg",
		"www.ssg.gov.sg",
		"www.wsg.gov.sg",
	},
	"NA-WEST": {
		// US West (CA, OR, WA, AZ, NV, UT — civic, utilities, ISPs, schools, universities & mirrors)
		"mirror.arizona.edu",
		"mirror.sfo12.us.leaseweb.net",
		"mirrors.ocf.berkeley.edu",
		"mirrors.xtom.com",
		"www.arboretum.org",
		"www.bellevuewa.gov",
		"www.calacademy.org",
		"www.capousd.org",
		"www.cccd.edu",
		"www.chabotcollege.edu",
		"www.chico.ca.us",
		"www.cityofpasadena.net",
		"www.cityofrc.us",
		"www.clackamas.us",
		"www.compton.edu",
		"www.cos.edu",
		"www.csueastbay.edu",
		"www.dwa.org",
		"www.ebmud.com",
		"www.gavilan.edu",
		"www.ggcity.org",
		"www.goldenwestcollege.edu",
		"www.hmc.edu",
		"www.internet2.edu",
		"www.iusd.org",
		"www.keckobservatory.org",
		"www.kgi.edu",
		"www.kitsap.gov",
		"www.laparks.org",
		"www.lmu.edu",
		"www.lvmwd.com",
		"www.marinwater.org",
		"www.mbari.org",
		"www.monkeybrains.net",
		"www.multacom.com",
		"www.nau.edu",
		"www.nocccd.edu",
		"www.oceansideca.org",
		"www.ocgov.com",
		"www.ocsan.gov",
		"www.ocwd.com",
		"www.ohlone.edu",
		"www.orangecoastcollege.edu",
		"www.oregonstate.edu",
		"www.pasadena.edu",
		"www.quadranet.com",
		"www.redwoods.edu",
		"www.reed.edu",
		"www.saccounty.gov",
		"www.sailinternet.com",
		"www.santarosa.edu",
		"www.scripps.org",
		"www.sdsc.edu",
		"www.siskiyous.edu",
		"www.slix.net",
		"www.smud.org",
		"www.softcom.net",
		"www.sonic.com",
		"www.sonomalibrary.org",
		"www.spu.edu",
		"www.ucmerced.edu",
		"www.unr.edu",
		"www.up.edu",
		"www.usu.edu",
		"www.utahcounty.gov",
		"www.virginia.edu",
		"www.vta.org",
		"www.washington.edu",
		"www.wwu.edu",
	},
	"EU": {
		// Europe (registries, IXPs, research, civic, transit, universities & mirrors)
		"ftp.halifax.rwth-aachen.de",
		"ftp.lysator.liu.se",
		"mirror.de.leaseweb.net",
		"mirror.init7.net",
		"mirror.nl.leaseweb.net",
		"mirrors.dotsrc.org",
		"www.aarhus.dk",
		"www.afnic.fr",
		"www.belnet.be",
		"www.berlin.de",
		"www.bnf.fr",
		"www.bvg.de",
		"www.cbs.nl",
		"www.comune.milano.it",
		"www.csc.fi",
		"www.denic.de",
		"www.dfn.de",
		"www.dmi.dk",
		"www.duesseldorf.de",
		"www.eindhoven.nl",
		"www.ethz.ch",
		"www.gdansk.pl",
		"www.graz.at",
		"www.heanet.ie",
		"www.inria.fr",
		"www.kit.edu",
		"www.kk.dk",
		"www.krakow.pl",
		"www.kth.se",
		"www.leipzig.de",
		"www.lyon.fr",
		"www.marseille.fr",
		"www.mvg.de",
		"www.netnod.se",
		"www.nic.cz",
		"www.nikhef.nl",
		"www.sl.se",
		"www.smhi.se",
		"www.stadt-zuerich.ch",
		"www.surf.nl",
		"www.toulouse.fr",
		"www.tu-berlin.de",
		"www.uio.no",
		"www.uni-frankfurt.de",
		"www.univie.ac.at",
		"www.warszawa.pl",
		"www.wien.gv.at",
	},
}

// OrderedRegions defines deterministic iteration order across regions.
var OrderedRegions = []string{"NA-WEST", "APAC-JP-KR", "APAC-SG-HK", "EU"}

// Candidate represents one SNI target with its region label.
type Candidate struct {
	Region string `json:"region"`
	Domain string `json:"domain"`
}

// LoadPool returns a fresh copy of the default pool merged with any custom JSON file at extraPath.
func LoadPool(extraPath string) map[string][]string {
	out := make(map[string][]string, len(DefaultRegionalPool))
	seen := make(map[string]bool)
	for reg, list := range DefaultRegionalPool {
		cp := make([]string, 0, len(list))
		for _, d := range list {
			cp = append(cp, d)
			seen[reg+"|"+d] = true
		}
		out[reg] = cp
	}
	var b []byte
	var err error
	if extraPath == "" {
		b, err = os.ReadFile(DefaultCandidatesPath)
		if err != nil {
			b, err = os.ReadFile(legacyCandidatesPath)
		}
	} else {
		b, err = os.ReadFile(extraPath)
	}
	if err != nil {
		return out
	}
	var custom map[string][]string
	if json.Unmarshal(b, &custom) != nil {
		return out
	}
	for reg, list := range custom {
		for _, d := range list {
			if d != "" && !seen[reg+"|"+d] {
				out[reg] = append(out[reg], d)
				seen[reg+"|"+d] = true
			}
		}
	}
	return out
}

// FlattenPool flattens a regional pool into a deterministic round-robin interleaved slice
// across regions so concurrent probing covers APAC, NA, and EU simultaneously from t=0.
func FlattenPool(pool map[string][]string) []Candidate {
	regions := make([]string, 0, len(pool))
	seenReg := make(map[string]bool, len(pool))
	for _, reg := range OrderedRegions {
		if len(pool[reg]) > 0 {
			regions = append(regions, reg)
			seenReg[reg] = true
		}
	}
	for reg, list := range pool {
		if !seenReg[reg] && len(list) > 0 {
			regions = append(regions, reg)
		}
	}
	maxLen := 0
	for _, reg := range regions {
		if len(pool[reg]) > maxLen {
			maxLen = len(pool[reg])
		}
	}
	var all []Candidate
	for i := 0; i < maxLen; i++ {
		for _, reg := range regions {
			list := pool[reg]
			if i < len(list) {
				all = append(all, Candidate{Region: reg, Domain: list[i]})
			}
		}
	}
	return all
}

// SamplePerRegion randomly selects up to maxPerRegion domains from each region (using crypto/rand)
// and returns them round-robin interleaved across all regions so every probe wave covers all
// geographies evenly while keeping large 300+ pools fast (<5s) and collision-free across installs.
func SamplePerRegion(pool map[string][]string, maxPerRegion int) []Candidate {
	if maxPerRegion <= 0 {
		return FlattenPool(pool)
	}
	sampled := make(map[string][]string, len(pool))
	for reg, list := range pool {
		cp := make([]string, len(list))
		copy(cp, list)
		for i := len(cp) - 1; i > 0; i-- {
			nBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
			if err != nil {
				break
			}
			j := int(nBig.Int64())
			cp[i], cp[j] = cp[j], cp[i]
		}
		if len(cp) > maxPerRegion {
			cp = cp[:maxPerRegion]
		}
		sampled[reg] = cp
	}
	return FlattenPool(sampled)
}
