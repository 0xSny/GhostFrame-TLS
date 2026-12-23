package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ghostframe/internal/client"
	"ghostframe/internal/gft"
)

const defaultOmniSignSourceURL = "https://github.com/0xSny/Ghost/releases/latest/download/source.json"

var (
	resIDMapMu       sync.RWMutex
	resExternalIDMap = map[string]string{}
)

func resetResidentialIDMap() {
	resIDMapMu.Lock()
	resExternalIDMap = map[string]string{}
	resIDMapMu.Unlock()
}

func updateResidentialIDMap(m map[string]string) {
	resIDMapMu.Lock()
	resExternalIDMap = make(map[string]string, len(m))
	for k, v := range m {
		if k != "" && v != "" {
			resExternalIDMap[k] = v
		}
	}
	resIDMapMu.Unlock()
}

func lookupResidentialMappedID(id string) string {
	resIDMapMu.RLock()
	mapped := resExternalIDMap[id]
	resIDMapMu.RUnlock()
	return mapped
}

// InvokeAction executes an in-place hot action against the active mobile Engine
// (or offline helper action when disconnected) and returns a JSON envelope {"ok":bool,"data":...,"error":string}.
func InvokeAction(action, payload string) string {
	data, err := invokeActionImpl(strings.ToLower(strings.TrimSpace(action)), strings.TrimSpace(payload))
	return marshalEnvelope(err, data)
}

func invokeActionImpl(action, payload string) (any, error) {
	switch action {
	case "update_link":
		return actionUpdateLink(payload)
	case "parse_chain_uri":
		return actionParseChainURI(payload)
	case "check_update":
		return actionCheckUpdate(payload)
	case "ping_node":
		return actionPingNode(payload)
	case "ping_all_nodes":
		return actionPingAllNodes(payload)
	case "traffic_stats":
		return actionTrafficStats()
	case "traffic_flush":
		return actionTrafficFlush()
	case "traffic_reset":
		return actionTrafficReset()
	}

	mu.Lock()
	eng := engineInst
	isTunnel := tunnelExtState
	mu.Unlock()
	if eng == nil {
		return nil, errors.New("mobile: engine not started")
	}

	switch action {
	case "ping_now":
		pr, err := eng.PingNow()
		if err != nil {
			return nil, err
		}
		return map[string]any{"rtt_ms": pr.RTTMs, "transport": pr.Transport}, nil

	case "rotate_sni":
		var req struct {
			SNI string `json:"sni"`
		}
		if payload != "" && payload != "{}" {
			_ = json.Unmarshal([]byte(payload), &req)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return eng.RotateActiveNodeSNI(ctx, req.SNI)

	case "select_node":
		var req struct {
			Index          int     `json:"index"`
			URI            string  `json:"uri"`
			Group          string  `json:"group"`
			MonthlyQuotaGB float64 `json:"monthly_quota_gb"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		deactivated := eng.DeactivateResidentialIfPinnedFront()
		idx := req.Index
		if strings.TrimSpace(req.URI) != "" {
			importedIdx, ierr := eng.ImportLinkToGroup(req.URI, false, req.Group)
			if ierr != nil {
				return nil, ierr
			}
			idx = importedIdx
			if req.MonthlyQuotaGB >= 0 {
				_ = eng.SetNodeMonthlyQuota(idx, req.MonthlyQuotaGB)
			}
		}
		if err := eng.SelectNode(idx); err != nil {
			return nil, err
		}
		return map[string]any{
			"active_node":             idx,
			"deactivated_residential": deactivated,
		}, nil

	case "sync_nodes":
		var req struct {
			Nodes      []mobileNodeEntry `json:"nodes"`
			NodeGroups []string          `json:"node_groups"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		for _, g := range req.NodeGroups {
			if cg := strings.TrimSpace(g); cg != "" {
				_ = eng.AddNodeGroup(cg)
			}
		}
		for _, existing := range eng.NodeGroups() {
			keep := false
			for _, g := range req.NodeGroups {
				if strings.TrimSpace(g) == existing {
					keep = true
					break
				}
			}
			if !keep {
				_ = eng.DeleteNodeGroup(existing)
			}
		}
		for _, n := range req.Nodes {
			u := strings.TrimSpace(n.URI)
			if u == "" {
				continue
			}
			idx, ierr := eng.ImportLinkToGroup(u, false, n.Group)
			if ierr != nil || idx < 0 {
				continue
			}
			_ = eng.SetNodeGroup(idx, n.Group)
			if n.MonthlyQuotaGB >= 0 {
				_ = eng.SetNodeMonthlyQuota(idx, n.MonthlyQuotaGB)
			}
		}
		return map[string]any{"ok": true}, nil

	case "disconnect_draining":
		var req struct {
			ID uint64 `json:"id"`
		}
		if payload != "" && payload != "{}" {
			_ = json.Unmarshal([]byte(payload), &req)
		}
		closed := eng.DisconnectDrainingNode(req.ID)
		return map[string]any{"closed": closed, "draining_nodes": eng.DrainingNodes()}, nil

	case "set_route_mode":
		var req struct {
			Mode string `json:"mode"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		mode := client.RouteMode(strings.ToLower(strings.TrimSpace(req.Mode)))
		if err := eng.SetRouteMode(mode); err != nil {
			return nil, err
		}
		if isTunnel {
			eng.SetDirectDNSBypass(mode != client.RouteCore)
		}
		if mode == client.RouteCore {
			StopTUN()
		}
		return map[string]any{"route_mode": string(mode)}, nil

	case "set_transport":
		var req struct {
			Transport string `json:"transport"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		if err := eng.SetTransport(req.Transport); err != nil {
			return nil, err
		}
		return map[string]any{"transport": req.Transport}, nil

	case "set_ipv6":
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		if err := eng.SetEnableIPv6(req.Enabled); err != nil {
			return nil, err
		}
		return map[string]any{"enable_ipv6": req.Enabled}, nil

	case "set_block_stun":
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		if err := eng.SetBlockStunBypass(req.Enabled); err != nil {
			return nil, err
		}
		return map[string]any{"block_stun_bypass": req.Enabled}, nil

	case "set_auto_failover":
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		if err := eng.SetAutoFailover(req.Enabled); err != nil {
			return nil, err
		}
		return map[string]any{"auto_failover": req.Enabled}, nil

	case "set_params":
		var req struct {
			UpMbps   int     `json:"up_mbps"`
			DownMbps int     `json:"down_mbps"`
			HopRange *string `json:"hop_range"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		if err := eng.SetBandwidthLimits(req.UpMbps, req.DownMbps); err != nil {
			return nil, err
		}
		if req.HopRange != nil {
			curHop, _ := eng.Status()["hop_range"].(string)
			nextHop := strings.TrimSpace(*req.HopRange)
			if nextHop != strings.TrimSpace(curHop) {
				if err := eng.SetHopRange(nextHop); err != nil {
					return nil, err
				}
			}
		}
		return map[string]any{"up_mbps": req.UpMbps, "down_mbps": req.DownMbps}, nil

	case "set_ports":
		var req struct {
			SocksPort int `json:"socks_port"`
			HTTPPort  int `json:"http_port"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		if err := eng.SetProxyPorts(req.SocksPort, req.HTTPPort); err != nil {
			return nil, err
		}
		return map[string]any{"socks_port": req.SocksPort, "http_port": req.HTTPPort}, nil

	case "set_port_bindings":
		var req struct {
			Bindings []mobilePortBinding `json:"bindings"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		var out []client.PortBindingConfig
		for _, b := range req.Bindings {
			if !b.Enabled || b.Port < 1024 || b.Port > 65535 || strings.TrimSpace(b.LinkURI) == "" {
				continue
			}
			idx, ierr := eng.ImportLink(b.LinkURI, false)
			if ierr != nil || idx < 0 {
				continue
			}
			out = append(out, client.PortBindingConfig{
				Port:      b.Port,
				NodeIndex: idx,
				Enabled:   true,
				Remark:    strings.TrimSpace(b.Remark),
			})
		}
		if err := eng.SetPortBindings(out); err != nil {
			return nil, err
		}
		return map[string]any{"port_bindings": eng.PortBindingsStatus()}, nil

	case "set_custom_rules":
		var req struct {
			Lines []string `json:"lines"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		if err := eng.SetCustomRules(req.Lines); err != nil {
			return nil, err
		}
		return map[string]any{"custom_rules": eng.CustomRules()}, nil

	case "append_custom_rule":
		var req struct {
			Rule string `json:"rule"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		if err := eng.AppendCustomRule(req.Rule); err != nil {
			return nil, err
		}
		return map[string]any{"custom_rules": eng.CustomRules()}, nil

	case "residential_sync":
		var req struct {
			Nodes  []client.ResidentialNode `json:"nodes"`
			Active string                   `json:"active"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		// Ensure caller's desired active node exists before pruning stale nodes.
		existingList, _ := eng.ResidentialNodes()
		wantedByEndpoint := make(map[string]client.ResidentialNode, len(req.Nodes))
		for _, rn := range req.Nodes {
			rn2 := rn
			if err := rn2.NormalizeAndValidate(); err != nil {
				continue
			}
			key := fmt.Sprintf("%s|%s|%d|%s", rn2.Protocol, rn2.Host, rn2.Port, rn2.Username)
			wantedByEndpoint[key] = rn2
		}

		activeTargetID := ""
		activeWanted := strings.TrimSpace(req.Active)

		// Delete nodes no longer present.
		for _, ex := range existingList {
			key := fmt.Sprintf("%s|%s|%d|%s", ex.Protocol, ex.Host, ex.Port, ex.Username)
			if _, keep := wantedByEndpoint[key]; !keep {
				_ = eng.DeleteResidentialNode(ex.ID)
			}
		}

		// Import / update desired nodes and map caller ID -> engine ID.
		idMap := make(map[string]string, len(req.Nodes)*4)
		for i, rn := range req.Nodes {
			rn2 := rn
			if err := rn2.NormalizeAndValidate(); err != nil {
				continue
			}
			if i > 0 {
				time.Sleep(time.Microsecond)
			}
			saved, ierr := eng.ImportResidentialURI(rn2.FormatURI(), rn2.FrontNodeIdx)
			if ierr != nil {
				continue
			}
			_, _ = eng.SetResidentialFrontNode(saved.ID, rn2.FrontNodeIdx)
			if extID := strings.TrimSpace(rn.ID); extID != "" {
				idMap[extID] = saved.ID
			}
			idMap[saved.ID] = saved.ID
			if rn2.Name != "" {
				idMap[rn2.Name] = saved.ID
			}
			idMap[fmt.Sprintf("%s:%d", rn2.Host, rn2.Port)] = saved.ID
		}
		updateResidentialIDMap(idMap)
		if activeWanted != "" {
			if mapped, ok := idMap[activeWanted]; ok {
				activeTargetID = mapped
			} else {
				activeTargetID = resolveResidentialTarget(eng, activeWanted, "", "", 0, "")
			}
		}
		frontIdx, needSwitch, err := eng.ActivateResidentialNode(activeTargetID)
		if err != nil {
			return nil, err
		}
		if needSwitch && frontIdx >= 0 {
			go func(e *client.Engine, idx int) {
				_ = e.SelectNode(idx)
			}(eng, frontIdx)
		}
		return map[string]any{
			"active_id":   activeTargetID,
			"front_idx":   frontIdx,
			"need_switch": needSwitch,
		}, nil

	case "residential_ping":
		var req struct {
			ID       string `json:"id"`
			Protocol string `json:"protocol"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Username string `json:"username"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		targetID := resolveResidentialTarget(eng, req.ID, req.Protocol, req.Host, req.Port, req.Username)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		res := eng.PingResidentialNode(ctx, targetID)
		if extID := strings.TrimSpace(req.ID); extID != "" {
			res.ID = extID
		}
		return res, nil

	case "residential_check":
		var req struct {
			ID       string `json:"id"`
			Protocol string `json:"protocol"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Username string `json:"username"`
		}
		if err := decodeActionPayload(payload, &req); err != nil {
			return nil, err
		}
		targetID := resolveResidentialTarget(eng, req.ID, req.Protocol, req.Host, req.Port, req.Username)
		ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
		defer cancel()
		res := eng.CheckResidentialNode(ctx, targetID)
		if extID := strings.TrimSpace(req.ID); extID != "" {
			res.ID = extID
		}
		return res, nil

	default:
		return nil, fmt.Errorf("mobile: unknown action %q", action)
	}
}

func resolveResidentialTarget(eng *client.Engine, id, proto, host string, port int, username string) string {
	want := strings.TrimSpace(id)
	list, _ := eng.ResidentialNodes()
	if want != "" {
		for _, rn := range list {
			if rn.ID == want {
				return rn.ID
			}
		}
		if mapped := lookupResidentialMappedID(want); mapped != "" {
			for _, rn := range list {
				if rn.ID == mapped {
					return rn.ID
				}
			}
		}
	}
	wantHost := strings.TrimSpace(strings.Trim(host, "[]"))
	wantProto := strings.ToLower(strings.TrimSpace(proto))
	if wantProto == "" || wantProto == "socks" || wantProto == "socks5h" {
		wantProto = "socks5"
	}
	wantUser := strings.TrimSpace(username)
	if wantHost != "" && port > 0 {
		for _, rn := range list {
			if strings.EqualFold(rn.Host, wantHost) && rn.Port == port && rn.Protocol == wantProto && rn.Username == wantUser {
				return rn.ID
			}
		}
	}
	if want != "" {
		for _, rn := range list {
			if rn.Name == want || fmt.Sprintf("%s:%d", rn.Host, rn.Port) == want {
				return rn.ID
			}
		}
	}
	return want
}

func decodeActionPayload(payload string, dst any) error {
	if strings.TrimSpace(payload) == "" {
		return errors.New("mobile: missing action payload")
	}
	if err := json.Unmarshal([]byte(payload), dst); err != nil {
		return fmt.Errorf("mobile: invalid action payload: %w", err)
	}
	return nil
}

func actionUpdateLink(payload string) (any, error) {
	var req struct {
		URI       string  `json:"uri"`
		SNI       *string `json:"sni"`
		Remark    *string `json:"remark"`
		Transport *string `json:"transport"`
		HopRange  *string `json:"hop_range"`
		UpMbps    *int    `json:"up_mbps"`
		DownMbps  *int    `json:"down_mbps"`
	}
	if err := decodeActionPayload(payload, &req); err != nil {
		return nil, err
	}
	link, err := gft.ParseLink(strings.TrimSpace(req.URI))
	if err != nil {
		return nil, err
	}
	if req.SNI != nil {
		s := strings.TrimSpace(*req.SNI)
		if s != "" {
			link.SNI = s
		}
	}
	if req.Remark != nil {
		r := strings.TrimSpace(*req.Remark)
		if r != "" {
			link.Remark = r
		}
	}
	if req.Transport != nil {
		t := strings.ToLower(strings.TrimSpace(*req.Transport))
		if t != "" {
			link.Transport = t
		}
	}
	if req.HopRange != nil {
		link.HopRange = strings.TrimSpace(*req.HopRange)
	}
	if req.UpMbps != nil && *req.UpMbps >= 0 {
		link.UpMbps = *req.UpMbps
	}
	if req.DownMbps != nil && *req.DownMbps >= 0 {
		link.DownMbps = *req.DownMbps
	}
	if err := link.Validate(); err != nil {
		return nil, err
	}
	remark := strings.TrimSpace(link.Remark)
	if remark == "" {
		remark = fmt.Sprintf("%s:%d", link.Host, link.Port)
	}
	return parsedLinkInfo{
		Host:      link.Host,
		Port:      link.Port,
		SNI:       link.SNI,
		Verify:    link.EffectiveVerify(),
		Transport: link.EffectiveTransport(),
		HopRange:  link.HopRange,
		UpMbps:    link.UpMbps,
		DownMbps:  link.DownMbps,
		Remark:    remark,
		URI:       link.Encode(),
	}, nil
}

func actionParseChainURI(payload string) (any, error) {
	var req struct {
		URI string `json:"uri"`
	}
	if err := decodeActionPayload(payload, &req); err != nil {
		return nil, err
	}
	cfg, err := client.ParseChainProxyURI(req.URI)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func actionCheckUpdate(payload string) (any, error) {
	var req struct {
		CurrentVersion string `json:"current_version"`
		AssetName      string `json:"asset_name"`
	}
	if payload != "" && payload != "{}" {
		_ = json.Unmarshal([]byte(payload), &req)
	}
	curVer := strings.TrimSpace(req.CurrentVersion)
	if curVer == "" {
		curVer = Version
	}
	asset := strings.TrimSpace(req.AssetName)
	if asset == "" {
		asset = "Kestrel-Duo-Unsigned.ipa"
	}

	mu.Lock()
	eng := engineInst
	mu.Unlock()

	var tempEng *client.Engine
	if eng == nil {
		var err error
		tempEng, err = client.NewEngine("")
		if err != nil {
			return nil, err
		}
		defer tempEng.Close()
		eng = tempEng
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	info, err := eng.CheckClientUpdate(ctx, client.UpdateCheckOptions{
		AssetName:      asset,
		CurrentVersion: curVer,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"tag_name":            info.TagName,
		"current_version":     info.Current,
		"has_update":          info.HasUpdate,
		"asset_name":          info.AssetName,
		"asset_size":          info.AssetSize,
		"binary_url":          info.BinaryURL,
		"release_url":         info.ReleaseURL,
		"published_at":        info.PublishedAt,
		"release_notes":       info.ReleaseNotes,
		"omnisign_source_url": defaultOmniSignSourceURL,
	}, nil
}

func actionPingNode(payload string) (any, error) {
	var req struct {
		Index int    `json:"index"`
		URI   string `json:"uri"`
	}
	if err := decodeActionPayload(payload, &req); err != nil {
		return nil, err
	}
	mu.Lock()
	eng := engineInst
	mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	if eng != nil && strings.TrimSpace(req.URI) == "" {
		return eng.PingNode(ctx, req.Index), nil
	}
	if strings.TrimSpace(req.URI) != "" {
		link, err := gft.ParseLink(strings.TrimSpace(req.URI))
		if err != nil {
			return client.NodePingResult{Index: req.Index, RTTMs: -1, Error: err.Error()}, nil
		}
		if eng != nil {
			if st := eng.Status(); st != nil {
				if activeHost, _ := st["node_host"].(string); activeHost == link.Host {
					if activePort, _ := st["node_port"].(int); activePort == link.Port {
						if activeIdx, ok := st["active_node"].(int); ok {
							return eng.PingNode(ctx, activeIdx), nil
						}
					}
				}
			}
		}
		pr, perr := gft.Ping(ctx, link, 5*time.Second)
		if perr != nil {
			return client.NodePingResult{Index: req.Index, RTTMs: -1, Error: perr.Error()}, nil
		}
		ms := pr.KnockRTT.Milliseconds()
		if ms <= 0 {
			ms = 1
		}
		return client.NodePingResult{
			Index:     req.Index,
			RTTMs:     ms,
			Transport: "uTLS-" + link.EffectiveFP(),
		}, nil
	}
	return nil, errors.New("mobile: missing node index or uri")
}

func actionPingAllNodes(payload string) (any, error) {
	var req struct {
		URIs []string `json:"uris"`
	}
	if payload != "" && payload != "{}" {
		_ = json.Unmarshal([]byte(payload), &req)
	}
	mu.Lock()
	eng := engineInst
	mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()

	if len(req.URIs) > 0 && eng == nil {
		results := make([]client.NodePingResult, len(req.URIs))
		sem := make(chan struct{}, 3)
		var wg sync.WaitGroup
		for i, raw := range req.URIs {
			wg.Add(1)
			go func(idx int, uri string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					results[idx] = client.NodePingResult{Index: idx, RTTMs: -1, Error: ctx.Err().Error()}
					return
				}
				link, err := gft.ParseLink(strings.TrimSpace(uri))
				if err != nil {
					results[idx] = client.NodePingResult{Index: idx, RTTMs: -1, Error: err.Error()}
					return
				}
				pr, perr := gft.Ping(ctx, link, 5*time.Second)
				if perr != nil {
					results[idx] = client.NodePingResult{Index: idx, RTTMs: -1, Error: perr.Error()}
					return
				}
				ms := pr.KnockRTT.Milliseconds()
				if ms <= 0 {
					ms = 1
				}
				results[idx] = client.NodePingResult{
					Index:     idx,
					RTTMs:     ms,
					Transport: "uTLS-" + link.EffectiveFP(),
				}
			}(i, raw)
		}
		wg.Wait()
		return results, nil
	}

	if eng == nil {
		return nil, errors.New("mobile: engine not started")
	}

	if gft.IsLowMemMode() {
		nodesRaw, _ := eng.Status()["nodes"].([]client.NodeSummary)
		n := len(nodesRaw)
		if n == 0 {
			return []client.NodePingResult{}, nil
		}
		results := make([]client.NodePingResult, n)
		sem := make(chan struct{}, 3)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					results[idx] = client.NodePingResult{Index: idx, RTTMs: -1, Error: ctx.Err().Error()}
					return
				}
				results[idx] = eng.PingNode(ctx, idx)
			}(i)
		}
		wg.Wait()
		return results, nil
	}

	return eng.PingAllNodes(ctx), nil
}

func openTempTrafficEngine() (*client.Engine, func(), error) {
	mu.Lock()
	dir := dataDirState
	mu.Unlock()
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "kestrel-mobile")
	}
	_ = os.MkdirAll(dir, 0o700)
	eng, err := client.NewEngine(filepath.Join(dir, "mobile_runtime.json"))
	if err != nil {
		return nil, nil, err
	}
	return eng, func() { eng.Close() }, nil
}

func actionTrafficStats() (any, error) {
	mu.Lock()
	eng := engineInst
	mu.Unlock()
	if eng != nil {
		return eng.TrafficStatsSnapshot(), nil
	}
	tmp, cleanup, err := openTempTrafficEngine()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return tmp.TrafficStatsSnapshot(), nil
}

func actionTrafficFlush() (any, error) {
	mu.Lock()
	eng := engineInst
	mu.Unlock()
	if eng == nil {
		return map[string]any{"ok": true}, nil
	}
	if err := eng.FlushTrafficStats(); err != nil {
		return nil, err
	}
	return eng.TrafficStatsSnapshot(), nil
}

func actionTrafficReset() (any, error) {
	mu.Lock()
	eng := engineInst
	mu.Unlock()
	if eng != nil {
		if err := eng.ResetTrafficStats(); err != nil {
			return nil, err
		}
		return eng.TrafficStatsSnapshot(), nil
	}
	tmp, cleanup, err := openTempTrafficEngine()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	if err := tmp.ResetTrafficStats(); err != nil {
		return nil, err
	}
	return tmp.TrafficStatsSnapshot(), nil
}

func writeAtomicRuntimeConfig(path string, cfg client.ClientConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func findOrAppendLink(nodes []*gft.Link, target *gft.Link, rawURI string) (int, []*gft.Link) {
	cleanURI := strings.TrimSpace(rawURI)
	for i, n := range nodes {
		if n == nil {
			continue
		}
		if n.Host == target.Host && n.Port == target.Port && n.PSK == target.PSK {
			return i, nodes
		}
		if cleanURI != "" && n.Encode() == cleanURI {
			return i, nodes
		}
	}
	nodes = append(nodes, target)
	return len(nodes) - 1, nodes
}

func safeChainSummary(cp client.ChainProxyConfig) string {
	if !cp.Enabled || cp.Host == "" || cp.Port <= 0 {
		return ""
	}
	if r := strings.TrimSpace(cp.Remark); r != "" {
		return r
	}
	proto := strings.ToLower(strings.TrimSpace(cp.Protocol))
	if proto == "" {
		proto = "socks5"
	}
	return fmt.Sprintf("%s://%s", proto, net.JoinHostPort(strings.Trim(cp.Host, "[]"), fmt.Sprintf("%d", cp.Port)))
}
