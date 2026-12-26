//go:build with_bgp

package bgp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	runtimeDebug "runtime/debug"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

type memorySample struct {
	Scenario       string `json:"scenario"`
	RuleSetRanges  int    `json:"rule_set_ranges"`
	IPv4Prefixes   int    `json:"ipv4_prefixes"`
	IPv6Prefixes   int    `json:"ipv6_prefixes"`
	PreGCHeapAlloc uint64 `json:"pre_gc_heap_alloc_bytes"`
	HeapAlloc      uint64 `json:"heap_alloc_bytes"`
	HeapInuse      uint64 `json:"heap_inuse_bytes"`
	HeapObjects    uint64 `json:"heap_objects"`
	StackInuse     uint64 `json:"stack_inuse_bytes"`
	Sys            uint64 `json:"sys_bytes"`
	TotalAlloc     uint64 `json:"total_alloc_bytes"`
	CurrentRSS     uint64 `json:"current_rss_bytes"`
	PeakRSS        uint64 `json:"peak_rss_bytes"`
	Goroutines     int    `json:"goroutines"`
	HeapProfile    string `json:"heap_profile,omitempty"`
}

func currentRSSBytes() uint64 {
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, parseErr := strconv.ParseUint(fields[1], 10, 64); parseErr == nil {
						return kb * 1024
					}
				}
			}
		}
	}
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		return 0
	}
	kb, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0
	}
	return kb * 1024
}

func peakRSSBytes() uint64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	if runtime.GOOS == "darwin" {
		return uint64(ru.Maxrss)
	}
	return uint64(ru.Maxrss) * 1024
}

func collectMemorySample(scenario string, profilePath string) memorySample {
	var preGC runtime.MemStats
	runtime.ReadMemStats(&preGC)

	runtime.GC()
	runtime.GC()
	runtimeDebug.FreeOSMemory()
	time.Sleep(50 * time.Millisecond)
	runtime.GC()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	// Capture RSS and goroutine metrics BEFORE pprof.WriteHeapProfile (which
	// allocates a gzip.Writer) and sample PeakRSS before CurrentRSS (which
	// spawns ps on macOS).
	peakRSS := peakRSSBytes()
	currentRSS := currentRSSBytes()
	goroutines := runtime.NumGoroutine()

	if profilePath != "" {
		if f, err := os.Create(profilePath); err == nil {
			_ = pprof.WriteHeapProfile(f)
			_ = f.Close()
		}
	}

	return memorySample{
		Scenario:       scenario,
		PreGCHeapAlloc: preGC.HeapAlloc,
		HeapAlloc:      ms.HeapAlloc,
		HeapInuse:      ms.HeapInuse,
		HeapObjects:    ms.HeapObjects,
		StackInuse:     ms.StackInuse,
		Sys:            ms.Sys,
		TotalAlloc:     ms.TotalAlloc,
		CurrentRSS:     currentRSS,
		PeakRSS:        peakRSS,
		Goroutines:     goroutines,
		HeapProfile:    profilePath,
	}
}

func writeSyntheticSRSRuleSet(t *testing.T, path string, count int) {
	t.Helper()
	cidrs := make([]string, 0, count)
	// Step by 2 in the third octet so adjacent /24s never merge into larger CIDRs.
	for i := 0; i < count; i++ {
		n := i * 2
		b1 := 10 + (n>>16)&0x3F
		b2 := (n >> 8) & 0xFF
		b3 := n & 0xFF
		cidrs = append(cidrs, fmt.Sprintf("%d.%d.%d.0/24", b1, b2, b3))
	}
	writeSRSRuleSet(t, path, cidrs...)
}

// TestBGPMemoryChild runs a single isolated sing-box instance in a child process
// so RSS and Go heap metrics exclude the parent's BGP test peer and harness.
func TestBGPMemoryChild(t *testing.T) {
	mode := os.Getenv("SB_MEM_CHILD_MODE")
	if mode == "" {
		t.Skip("helper process invoked by TestBGPMemoryMeasurement")
	}
	if os.Getenv("SB_MEM_EXACT_PPROF") == "1" {
		runtime.MemProfileRate = 1
	}

	srsPath := os.Getenv("SB_MEM_SRS_PATH")
	resultPath := os.Getenv("SB_MEM_RESULT_PATH")
	profilePath := os.Getenv("SB_MEM_PROFILE_PATH")
	readyFile := os.Getenv("SB_MEM_READY_FILE")
	continueFile := os.Getenv("SB_MEM_CONTINUE_FILE")
	peerPortStr := os.Getenv("SB_MEM_PEER_PORT")
	withBGP := os.Getenv("SB_MEM_WITH_BGP") == "1"
	passiveNoPeer := os.Getenv("SB_MEM_PASSIVE_NO_PEER") == "1"
	dualStack := os.Getenv("SB_MEM_DUAL_STACK") == "1"
	examplePolicy := os.Getenv("SB_MEM_EXAMPLE_POLICY") == "1"
	waitReload := os.Getenv("SB_MEM_WAIT_RELOAD") == "1"

	opts := option.Options{
		Log: &option.LogOptions{Disabled: true},
		Route: &option.RouteOptions{
			RuleSet: []option.RuleSet{
				{
					Type:   C.RuleSetTypeLocal,
					Tag:    badoption.Listable[string]{"geoip"},
					Format: C.RuleSetFormatBinary,
					LocalOptions: option.LocalRuleSet{
						Path: srsPath,
					},
				},
			},
			// Reference the rule-set in a routing rule so every scenario keeps
			// the loaded rule-set resident after StartStateStarted Cleanup().
			Rules: []option.Rule{
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							RuleSet: badoption.Listable[string]{"geoip"},
						},
						RuleAction: option.RuleAction{
							Action: C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{
								Outbound: "direct",
							},
						},
					},
				},
			},
		},
	}

	if withBGP {
		bgpOpts := &option.BGPServiceOptions{
			RouterID: addrPtr("192.0.2.1"),
			LocalAS:  65001,
			BGPAnnouncementOptions: option.BGPAnnouncementOptions{
				RuleSet:          badoption.Listable[string]{"geoip"},
				HoldTime:         durationPtr(30 * time.Second),
				ConnectRetryTime: badoption.Duration(100 * time.Millisecond),
				IdleHoldTime:     badoption.Duration(100 * time.Millisecond),
			},
		}
		if dualStack {
			bgpOpts.Families = badoption.Listable[string]{"ipv4", "ipv6"}
			bgpOpts.NextHop = badoption.Listable[netip.Addr]{
				netip.MustParseAddr("192.0.2.1"),
				netip.MustParseAddr("2001:db8::1"),
			}
		}
		if examplePolicy {
			bgpOpts.Prefixes = badoption.Listable[netip.Prefix]{
				netip.MustParsePrefix("198.18.0.0/15"),
			}
			bgpOpts.ExcludePrefixes = badoption.Listable[netip.Prefix]{
				netip.MustParsePrefix("192.0.2.0/24"),
			}
		}
		if passiveNoPeer {
			listenPort := reserveTCPPort(t)
			bgpOpts.Listen = addrPtr("127.0.0.1")
			bgpOpts.ListenPort = listenPort
			bgpOpts.Peers = []option.BGPPeerOptions{
				{
					RemoteAddress: addrPtr("127.0.0.1"),
					RemoteAS:      65002,
					Passive:       true,
				},
			}
		} else {
			port, err := strconv.Atoi(peerPortStr)
			require.NoError(t, err)
			bgpOpts.Peers = []option.BGPPeerOptions{
				{
					RemoteAddress: addrPtr("127.0.0.1"),
					RemotePort:    uint16(port),
					RemoteAS:      65002,
				},
			}
		}
		opts.Services = []option.Service{
			{
				Type:    C.TypeBGP,
				Tag:     "bgp-mem",
				Options: bgpOpts,
			},
		}
	}

	instance, err := box.New(box.Options{
		Context: include.Context(context.Background()),
		Options: opts,
	})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	defer instance.Close()

	var reloadedCh chan struct{}
	if waitReload {
		reloadedCh = make(chan struct{})
		rs, ok := instance.Router().RuleSet("geoip")
		require.True(t, ok, "rule-set %q not found", "geoip")
		var once sync.Once
		elem := rs.RegisterCallback(func(_ adapter.RuleSet) {
			once.Do(func() { close(reloadedCh) })
		})
		defer rs.UnregisterCallback(elem)
	}

	if readyFile != "" {
		require.NoError(t, os.WriteFile(readyFile, []byte("ready"), 0o600))
	}
	if continueFile != "" {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if _, statErr := os.Stat(continueFile); statErr == nil {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	if reloadedCh != nil {
		select {
		case <-reloadedCh:
		case <-time.After(15 * time.Second):
			t.Fatal("timed out waiting for rule-set reload in child process")
		}
	}

	// Capture all memory metrics BEFORE inspecting the rule-set so counting
	// ranges/prefixes does not allocate into the measured sample.
	sample := collectMemorySample(mode, profilePath)

	rs, ok := instance.Router().RuleSet("geoip")
	require.True(t, ok)
	for _, set := range rs.ExtractIPSet() {
		sample.RuleSetRanges += len(set.Ranges())
		for _, p := range set.Prefixes() {
			if p.Addr().Is4() {
				sample.IPv4Prefixes++
			} else {
				sample.IPv6Prefixes++
			}
		}
	}

	raw, err := json.MarshalIndent(sample, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(resultPath, raw, 0o600))
}

type childRunConfig struct {
	mode          string
	srsPath       string
	profileDir    string
	withBGP       bool
	passiveNoPeer bool
	dualStack     bool
	examplePolicy bool
	waitReload    bool
	exactPprof    bool
	peerPort      uint16
	onReady       func()
}

func runMemoryChild(t *testing.T, cfg childRunConfig) memorySample {
	t.Helper()
	tmpDir := t.TempDir()
	resultPath := filepath.Join(tmpDir, "result.json")
	readyFile := filepath.Join(tmpDir, "ready")
	continueFile := filepath.Join(tmpDir, "continue")
	logPath := filepath.Join(tmpDir, "child.log")
	profilePath := ""
	if cfg.profileDir != "" {
		profilePath = filepath.Join(cfg.profileDir, cfg.mode+".heap.pprof")
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestBGPMemoryChild$", "-test.v")
	env := append(os.Environ(),
		"SB_MEM_CHILD_MODE="+cfg.mode,
		"SB_MEM_SRS_PATH="+cfg.srsPath,
		"SB_MEM_RESULT_PATH="+resultPath,
		"SB_MEM_PROFILE_PATH="+profilePath,
		"SB_MEM_READY_FILE="+readyFile,
		"SB_MEM_CONTINUE_FILE="+continueFile,
	)
	if cfg.withBGP {
		env = append(env, "SB_MEM_WITH_BGP=1")
	}
	if cfg.passiveNoPeer {
		env = append(env, "SB_MEM_PASSIVE_NO_PEER=1")
	}
	if cfg.dualStack {
		env = append(env, "SB_MEM_DUAL_STACK=1")
	}
	if cfg.examplePolicy {
		env = append(env, "SB_MEM_EXAMPLE_POLICY=1")
	}
	if cfg.waitReload {
		env = append(env, "SB_MEM_WAIT_RELOAD=1")
	}
	if cfg.exactPprof {
		env = append(env, "SB_MEM_EXACT_PPROF=1")
	}
	if cfg.peerPort > 0 {
		env = append(env, "SB_MEM_PEER_PORT="+strconv.Itoa(int(cfg.peerPort)))
	}
	cmd.Env = env

	logFile, err := os.Create(logPath)
	require.NoError(t, err)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	require.NoError(t, cmd.Start())

	waited := false
	t.Cleanup(func() {
		if !waited && cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = logFile.Close()
	})

	readChildLog := func() string {
		data, readErr := os.ReadFile(logPath)
		if readErr != nil {
			return fmt.Sprintf("<read child log: %v>", readErr)
		}
		return string(data)
	}

	if !requireEventually(func() bool {
		_, statErr := os.Stat(readyFile)
		return statErr == nil
	}, 20*time.Second, 20*time.Millisecond) {
		require.Failf(t, "child did not start", "child %s did not start:\n%s", cfg.mode, readChildLog())
	}

	if cfg.onReady != nil {
		cfg.onReady()
	}
	require.NoError(t, os.WriteFile(continueFile, []byte("go"), 0o600))
	waitErr := cmd.Wait()
	waited = true
	_ = logFile.Close()
	require.NoError(t, waitErr, "child %s failed:\n%s", cfg.mode, readChildLog())

	raw, err := os.ReadFile(resultPath)
	require.NoError(t, err)
	var sample memorySample
	require.NoError(t, json.Unmarshal(raw, &sample))
	return sample
}

func requireEventually(cond func() bool, waitFor, tick time.Duration) bool {
	deadline := time.Now().Add(waitFor)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(tick)
	}
	return cond()
}

// TestBGPMemoryMeasurement measures steady-state RSS, peak RSS, and post-GC
// Go heap across isolated sing-box child processes using a real .srs file.
func TestBGPMemoryMeasurement(t *testing.T) {
	srsPath := os.Getenv("SING_BOX_BGP_MEM_SRS")
	if srsPath == "" {
		t.Skip("set SING_BOX_BGP_MEM_SRS to a local .srs file to run memory measurement")
	}
	profileDir := os.Getenv("SING_BOX_BGP_MEM_PROFILE_DIR")
	if profileDir != "" {
		require.NoError(t, os.MkdirAll(profileDir, 0o755))
	}

	workDir := t.TempDir()
	tinySRS := filepath.Join(workDir, "tiny-1.srs")
	writeSyntheticSRSRuleSet(t, tinySRS, 1)

	synth1kSRS := filepath.Join(workDir, "synth-1000.srs")
	writeSyntheticSRSRuleSet(t, synth1kSRS, 1000)

	synth10kSRS := filepath.Join(workDir, "synth-10000.srs")
	writeSyntheticSRSRuleSet(t, synth10kSRS, 10000)

	// Copy the GeoIP .srs file so the update scenario can rewrite it safely.
	geoCopy := filepath.Join(workDir, "geoip-copy.srs")
	origBytes, err := os.ReadFile(srsPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(geoCopy, origBytes, 0o600))

	// Decode the GeoIP .srs once in parent to build a modified variant that
	// preserves all IPv6 prefixes while replacing 100 IPv4 prefixes.
	f, err := os.Open(srsPath)
	require.NoError(t, err)
	compat, err := srs.Read(f, false)
	require.NoError(t, f.Close())
	require.NoError(t, err)
	plain, err := compat.Upgrade()
	require.NoError(t, err)

	var origV4, origV6 []string
	for _, r := range plain.Rules {
		if r.DefaultOptions.IPSet != nil {
			for _, p := range r.DefaultOptions.IPSet.Prefixes() {
				if p.Addr().Is4() {
					origV4 = append(origV4, p.String())
				} else {
					origV6 = append(origV6, p.String())
				}
			}
		}
		for _, c := range r.DefaultOptions.IPCIDR {
			p := netip.MustParsePrefix(c)
			if p.Addr().Is4() {
				origV4 = append(origV4, c)
			} else {
				origV6 = append(origV6, c)
			}
		}
	}
	require.Greater(t, len(origV4), 200, "GeoIP .srs must contain >200 IPv4 prefixes")

	updatedAll := make([]string, 0, len(origV4)+len(origV6))
	updatedAll = append(updatedAll, origV4[100:]...)
	// Step by 2 so the 100 added /24s do not merge into broader CIDRs.
	for i := 0; i < 100; i++ {
		updatedAll = append(updatedAll, fmt.Sprintf("198.18.%d.0/24", i*2))
	}
	updatedAll = append(updatedAll, origV6...)

	samples := make([]memorySample, 0, 12)

	// 1. Fixed baseline: 1 prefix without BGP vs with BGP + active peer.
	samples = append(samples, runMemoryChild(t, childRunConfig{
		mode: "baseline_1prefix_no_bgp", srsPath: tinySRS, profileDir: profileDir,
	}))
	{
		peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
		samples = append(samples, runMemoryChild(t, childRunConfig{
			mode: "baseline_1prefix_bgp_active_peer", srsPath: tinySRS, profileDir: profileDir,
			withBGP: true, peerPort: peer.port,
			onReady: func() {
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					return peer.plugin.ipv4EoRCount >= 1
				}, 10*time.Second, 20*time.Millisecond)
			},
		}))
		peer.close()
	}

	// 2. Scaling points: 1000 and 10000 non-adjacent /24 prefixes without vs with BGP.
	samples = append(samples, runMemoryChild(t, childRunConfig{
		mode: "synth_1000_no_bgp", srsPath: synth1kSRS, profileDir: profileDir,
	}))
	{
		peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
		samples = append(samples, runMemoryChild(t, childRunConfig{
			mode: "synth_1000_bgp_active_peer", srsPath: synth1kSRS, profileDir: profileDir,
			withBGP: true, peerPort: peer.port,
			onReady: func() {
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					return peer.plugin.ipv4EoRCount >= 1 && len(peer.plugin.ipv4RIB) == 1000
				}, 10*time.Second, 20*time.Millisecond)
			},
		}))
		peer.close()
	}

	samples = append(samples, runMemoryChild(t, childRunConfig{
		mode: "synth_10000_no_bgp", srsPath: synth10kSRS, profileDir: profileDir,
	}))
	{
		peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
		samples = append(samples, runMemoryChild(t, childRunConfig{
			mode: "synth_10000_bgp_active_peer", srsPath: synth10kSRS, profileDir: profileDir,
			withBGP: true, peerPort: peer.port,
			onReady: func() {
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					return peer.plugin.ipv4EoRCount >= 1 && len(peer.plugin.ipv4RIB) == 10000
				}, 10*time.Second, 20*time.Millisecond)
			},
		}))
		peer.close()
	}

	// 3. Real GeoIP rule-set: no BGP, BGP no peer, BGP active peer (IPv4),
	// BGP active peer (dual-stack IPv4+IPv6), and BGP after live delta update.
	samples = append(samples, runMemoryChild(t, childRunConfig{
		mode: "geoip_no_bgp", srsPath: srsPath, profileDir: profileDir,
	}))
	samples = append(samples, runMemoryChild(t, childRunConfig{
		mode: "geoip_bgp_no_peer", srsPath: srsPath, profileDir: profileDir,
		withBGP: true, passiveNoPeer: true,
	}))
	{
		peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
		samples = append(samples, runMemoryChild(t, childRunConfig{
			mode: "geoip_bgp_active_peer", srsPath: srsPath, profileDir: profileDir,
			withBGP: true, peerPort: peer.port,
			onReady: func() {
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					return peer.plugin.ipv4EoRCount >= 1 && len(peer.plugin.ipv4RIB) == len(origV4)
				}, 15*time.Second, 20*time.Millisecond)
			},
		}))
		peer.close()
	}
	if len(origV6) > 0 {
		peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, true)
		samples = append(samples, runMemoryChild(t, childRunConfig{
			mode: "geoip_bgp_dualstack_active_peer", srsPath: srsPath, profileDir: profileDir,
			withBGP: true, dualStack: true, peerPort: peer.port,
			onReady: func() {
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					return peer.plugin.ipv4EoRCount >= 1 && peer.plugin.ipv6EoRCount >= 1 &&
						len(peer.plugin.ipv4RIB) == len(origV4) && len(peer.plugin.ipv6RIB) == len(origV6)
				}, 15*time.Second, 20*time.Millisecond)
			},
		}))
		peer.close()
	}
	// Documented example.json policy (rule_set + prefixes 198.18.0.0/15 +
	// exclude_prefixes 192.0.2.0/24 via netipx.IPSetBuilder), steady-state and
	// after live reload, alongside matched no-BGP reload baseline.
	{
		peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
		samples = append(samples, runMemoryChild(t, childRunConfig{
			mode: "geoip_bgp_example_policy", srsPath: srsPath, profileDir: profileDir,
			withBGP: true, examplePolicy: true, peerPort: peer.port,
			onReady: func() {
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					_, hasFakeIP := peer.plugin.ipv4RIB[netip.MustParsePrefix("198.18.0.0/15")]
					return peer.plugin.ipv4EoRCount >= 1 && hasFakeIP
				}, 15*time.Second, 20*time.Millisecond)
			},
		}))
		peer.close()
	}
	{
		geoNoBGPCopy := filepath.Join(workDir, "geoip-nobgp-copy.srs")
		require.NoError(t, os.WriteFile(geoNoBGPCopy, origBytes, 0o600))
		samples = append(samples, runMemoryChild(t, childRunConfig{
			mode: "geoip_no_bgp_after_update", srsPath: geoNoBGPCopy, profileDir: profileDir,
			waitReload: true,
			onReady: func() {
				writeSRSRuleSet(t, geoNoBGPCopy, updatedAll...)
			},
		}))
	}
	{
		peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
		samples = append(samples, runMemoryChild(t, childRunConfig{
			mode: "geoip_bgp_after_update", srsPath: geoCopy, profileDir: profileDir,
			withBGP: true, peerPort: peer.port,
			onReady: func() {
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					return peer.plugin.ipv4EoRCount >= 1 && len(peer.plugin.ipv4RIB) == len(origV4)
				}, 15*time.Second, 20*time.Millisecond)

				writeSRSRuleSet(t, geoCopy, updatedAll...)
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					_, hasNew := peer.plugin.ipv4RIB[netip.MustParsePrefix("198.18.198.0/24")]
					_, hasOld := peer.plugin.ipv4RIB[netip.MustParsePrefix(origV4[0])]
					return hasNew && !hasOld
				}, 15*time.Second, 20*time.Millisecond)
			},
		}))
		peer.close()
	}
	{
		geoExampleCopy := filepath.Join(workDir, "geoip-example-copy.srs")
		require.NoError(t, os.WriteFile(geoExampleCopy, origBytes, 0o600))
		peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
		samples = append(samples, runMemoryChild(t, childRunConfig{
			mode: "geoip_bgp_example_policy_after_update", srsPath: geoExampleCopy, profileDir: profileDir,
			withBGP: true, examplePolicy: true, peerPort: peer.port,
			onReady: func() {
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					_, hasFakeIP := peer.plugin.ipv4RIB[netip.MustParsePrefix("198.18.0.0/15")]
					return peer.plugin.ipv4EoRCount >= 1 && hasFakeIP
				}, 15*time.Second, 20*time.Millisecond)

				writeSRSRuleSet(t, geoExampleCopy, updatedAll...)
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					_, hasOld := peer.plugin.ipv4RIB[netip.MustParsePrefix(origV4[0])]
					_, hasFakeIP := peer.plugin.ipv4RIB[netip.MustParsePrefix("198.18.0.0/15")]
					return !hasOld && hasFakeIP
				}, 15*time.Second, 20*time.Millisecond)
			},
		}))
		peer.close()
	}

	// 4. Separate exact-sampling (MemProfileRate=1) heap profiles for byte-level
	// structure attribution without affecting the RSS/Heap figures above.
	if profileDir != "" {
		_ = runMemoryChild(t, childRunConfig{
			mode: "exact_geoip_no_bgp", srsPath: srsPath, profileDir: profileDir, exactPprof: true,
		})
		peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
		_ = runMemoryChild(t, childRunConfig{
			mode: "exact_geoip_bgp_active_peer", srsPath: srsPath, profileDir: profileDir,
			withBGP: true, exactPprof: true, peerPort: peer.port,
			onReady: func() {
				require.Eventually(t, func() bool {
					peer.plugin.mu.Lock()
					defer peer.plugin.mu.Unlock()
					return peer.plugin.ipv4EoRCount >= 1 && len(peer.plugin.ipv4RIB) == len(origV4)
				}, 15*time.Second, 20*time.Millisecond)
			},
		})
		peer.close()
	}

	out, err := json.MarshalIndent(samples, "", "  ")
	require.NoError(t, err)
	t.Logf("\nMEMORY_BENCHMARK_JSON_START\n%s\nMEMORY_BENCHMARK_JSON_END", string(out))
	if outFile := os.Getenv("SING_BOX_BGP_MEM_OUT"); outFile != "" {
		require.NoError(t, os.WriteFile(outFile, out, 0o644))
	}
}
