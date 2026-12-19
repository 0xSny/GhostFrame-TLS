package sni

import (
	"crypto/rand"
	"encoding/json"
	"math/big"
	"os"
)

const DefaultCandidatesPath = "/etc/kestrel/sni_candidates.json"

const legacyCandidatesPath = "/etc/gft/sni_candidates.json"

// DefaultRegionalPool contains 276 DoH- and Mainland-China-verified, diverse, non-CDN,
// zero-HRR TLS 1.3 + HTTP/2 independent origins (unique IPv4 per entry, <=2 per /24,
// <=4 per eTLD+1) grouped by verified IP region.
// Note: APAC-SG-HK retains its legacy region key for compatibility but holds pure East Asia (HK/TW) origins.
var DefaultRegionalPool = map[string][]string{
	"APAC-JP-KR": {
		// Japan (universities, research, societies, ISPs & mirrors)
		"ftp.yz.yamagata-u.ac.jp",
		"mirror.xtom.jp",
		"mirrors.cat.net",
		"www.4gamer.net",
		"www.aichi-u.ac.jp",
		"www.akita-u.ac.jp",
		"www.chiba-u.ac.jp",
		"www.chibatech.ac.jp",
		"www.ehime-u.ac.jp",
		"www.fpu.ac.jp",
		"www.gpwu.ac.jp",
		"www.grips.ac.jp",
		"www.hirosaki-u.ac.jp",
		"www.hit-u.ac.jp",
		"www.hokusei.ac.jp",
		"www.hue.ac.jp",
		"www.janog.gr.jp",
		"www.josai.ac.jp",
		"www.kagoshima-u.ac.jp",
		"www.kanazawa-u.ac.jp",
		"www.kanto-gakuin.ac.jp",
		"www.kobe-cufs.ac.jp",
		"www.konan-u.ac.jp",
		"www.kpu.ac.jp",
		"www.kushiro-pu.ac.jp",
		"www.kyushu-u.ac.jp",
		"www.kyutech.ac.jp",
		"www.nagoya-cu.ac.jp",
		"www.nakamura-u.ac.jp",
		"www.nig.ac.jp",
		"www.nii.ac.jp",
		"www.nipr.ac.jp",
		"www.oita-u.ac.jp",
		"www.osaka-u.ac.jp",
		"www.osakac.ac.jp",
		"www.pu-kumamoto.ac.jp",
		"www.ritsumei.ac.jp",
		"www.ryukoku.ac.jp",
		"www.ryukyu.ac.jp",
		"www.saga-u.ac.jp",
		"www.saitama-u.ac.jp",
		"www.seinan-gu.ac.jp",
		"www.shumei-u.ac.jp",
		"www.spring8.or.jp",
		"www.sugiyama-u.ac.jp",
		"www.tama.ac.jp",
		"www.tamagawa.jp",
		"www.tohtech.ac.jp",
		"www.tottori-u.ac.jp",
		"www.tpu.ac.jp",
		"www.tsuru.ac.jp",
		"www.u-shimane.ac.jp",
		"www.wakayama-u.ac.jp",
		"www.yamanashi-ken.ac.jp",
		"www.yasuda-u.ac.jp",
		// South Korea (universities, research, portals & mirrors)
		"ftp.lanet.kr",
		"mirror.navercorp.com",
		"www.chongshin.ac.kr",
		"www.dreamline.co.kr",
		"www.iwinv.kr",
		"www.kofst.or.kr",
		"www.syu.ac.kr",
		"www.uos.ac.kr",
	},
	"APAC-SG-HK": {
		// Hong Kong (universities, hospitals, civic & mirrors — pure East Asia, no SEA/SG)
		"web.edu.hku.hk",
		"www.cb.cityu.edu.hk",
		"www.citybus.com.hk",
		"www.conservancy.org.hk",
		"www.cs.cityu.edu.hk",
		"www.gleneagles.hk",
		"www.hkah.org.hk",
		"www.hkapa.edu",
		"www.hkiud.org",
		"www.hkma.org.hk",
		"www.hkpl.gov.hk",
		"www.lib.eduhk.hk",
		"www.lib.hku.hk",
		"www.pmq.org.hk",
		"www.starferry.com.hk",
		"www.stjohn.org.hk",
		"www.stpaul.org.hk",
		"www.zuni.org.hk",
		// Taiwan (universities, departments, registries, transit & research)
		"csie.ntu.edu.tw",
		"mirror.archlinux.tw",
		"www.chu.edu.tw",
		"www.citi.sinica.edu.tw",
		"www.csu.edu.tw",
		"www.ctust.edu.tw",
		"www.cute.edu.tw",
		"www.iis.sinica.edu.tw",
		"www.ncku.edu.tw",
		"www.ncu.edu.tw",
		"www.nknu.edu.tw",
		"www.nkust.edu.tw",
		"www.npu.edu.tw",
		"www.ntou.edu.tw",
		"www.ntsec.gov.tw",
		"www.ntsu.edu.tw",
		"www.ntust.edu.tw",
		"www.nutc.edu.tw",
		"www.so-net.net.tw",
		"www.tajen.edu.tw",
		"www.tasa.org.tw",
		"www.tcu.edu.tw",
		"www.ttu.edu.tw",
		"www.tut.edu.tw",
		"www.twnic.tw",
		"www.tymetro.com.tw",
		"www.uch.edu.tw",
	},
	"NA-WEST": {
		// US West & Canada West (universities, depts, labs, civic, utilities, ISPs & mirrors)
		"amath.washington.edu",
		"atmos.ucla.edu",
		"avo.alaska.edu",
		"botanicgardens.uw.edu",
		"byu.edu",
		"caas.usu.edu",
		"cinema.usc.edu",
		"cordc.ucsd.edu",
		"cs.wwu.edu",
		"csueastbay.edu",
		"engineering.oregonstate.edu",
		"flux.utah.edu",
		"fowler.ucla.edu",
		"hcde.washington.edu",
		"ischool.uw.edu",
		"kipac.stanford.edu",
		"law.hawaii.edu",
		"law.uci.edu",
		"lib.byu.edu",
		"library.arizona.edu",
		"library.fullerton.edu",
		"library.ualberta.ca",
		"library.ucsd.edu",
		"library.uoregon.edu",
		"math.washington.edu",
		"math.wsu.edu",
		"mirror.xtom.com",
		"nhmu.utah.edu",
		"oceannetworks.ca",
		"optometry.berkeley.edu",
		"reed.edu",
		"sci.utah.edu",
		"scripps.ucsd.edu",
		"stat.uci.edu",
		"today.ucsd.edu",
		"usu.edu",
		"wwu.edu",
		"www.4cd.edu",
		"www.chaminade.edu",
		"www.chico.ca.us",
		"www.cityofboise.org",
		"www.cityofpasadena.net",
		"www.coastline.edu",
		"www.compton.edu",
		"www.cs.washington.edu",
		"www.csueastbay.edu",
		"www.douglascollege.ca",
		"www.evmwd.com",
		"www.ggcity.org",
		"www.hmc.edu",
		"www.iccu.com",
		"www.jacksoncountyor.gov",
		"www.lmu.edu",
		"www.lwtech.edu",
		"www.macewan.ca",
		"www.marinwater.org",
		"www.mbari.org",
		"www.monkeybrains.net",
		"www.multacom.com",
		"www.nanoos.org",
		"www.ocf.berkeley.edu",
		"www.oregonstate.edu",
		"www.osuosl.org",
		"www.pasadena.edu",
		"www.pwpweb.com",
		"www.quadranet.com",
		"www.rainierconnect.com",
		"www.redondo.org",
		"www.sailinternet.com",
		"www.samuelmerritt.edu",
		"www.santafenm.gov",
		"www.sbctc.edu",
		"www.sdccu.com",
		"www.sdsc.edu",
		"www.seattlecentral.edu",
		"www.shasta.com",
		"www.siskiyoutelephone.com",
		"www.slcc.edu",
		"www.slix.net",
		"www.softcom.net",
		"www.sonic.com",
		"www.southseattle.edu",
		"www.spscc.edu",
		"www.suu.edu",
		"www.syringanetworks.net",
		"www.tdpud.org",
		"www.ucmerced.edu",
		"www.up.edu",
		"www.utahcounty.gov",
		"www.ventura.org",
		"www.whitworth.edu",
		"www.wnmu.edu",
		"www.wvc.edu",
		"www.yucaipa.gov",
	},
	"EU": {
		// Europe (registries, IXPs, research, civic, universities & mirrors)
		"ftp.halifax.rwth-aachen.de",
		"ftp.lysator.liu.se",
		"mirror.dogado.de",
		"mirror.init7.net",
		"www.aarhus.dk",
		"www.afnic.fr",
		"www.bcix.de",
		"www.belnet.be",
		"www.bnf.fr",
		"www.bvg.de",
		"www.chalmers.se",
		"www.cnrs.fr",
		"www.csc.fi",
		"www.cvut.cz",
		"www.dfn.de",
		"www.dmi.dk",
		"www.dtu.dk",
		"www.ethz.ch",
		"www.eurid.eu",
		"www.fau.de",
		"www.fraunhofer.de",
		"www.fz-juelich.de",
		"www.gdansk.pl",
		"www.graz.at",
		"www.gu.se",
		"www.hannover.de",
		"www.heanet.ie",
		"www.hetzner.com",
		"www.init7.net",
		"www.innsbruck.gv.at",
		"www.inria.fr",
		"www.jku.at",
		"www.kcl.ac.uk",
		"www.kit.edu",
		"www.kk.dk",
		"www.krakow.pl",
		"www.lyon.fr",
		"www.mix-it.net",
		"www.muni.cz",
		"www.netcologne.de",
		"www.netnod.se",
		"www.nic.cz",
		"www.nikhef.nl",
		"www.nuernberg.de",
		"www.polimi.it",
		"www.polytechnique.edu",
		"www.prague.eu",
		"www.punktum.dk",
		"www.pw.edu.pl",
		"www.salzburg.at",
		"www.smhi.se",
		"www.surf.nl",
		"www.toulouse.fr",
		"www.tu-berlin.de",
		"www.tu-dresden.de",
		"www.tuwien.ac.at",
		"www.ugent.be",
		"www.uio.no",
		"www.ulb.be",
		"www.uni-frankfurt.de",
		"www.uni-freiburg.de",
		"www.uni-goettingen.de",
		"www.uni-koeln.de",
		"www.uni-leipzig.de",
		"www.uni-stuttgart.de",
		"www.unibas.ch",
		"www.unibe.ch",
		"www.univie.ac.at",
		"www.utu.fi",
		"www.utwente.nl",
		"www.uu.nl",
		"www.uzh.ch",
		"www.vix.at",
		"www.warszawa.pl",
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
