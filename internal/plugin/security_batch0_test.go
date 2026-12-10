package plugin

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nwflower/reims-go/internal/downloader"
	"github.com/Nwflower/reims-go/internal/plugin/sidecarproc"
	"github.com/Nwflower/reims-go/pkg/pluginproto"
)

func TestL4EntriesScannerAndRisksCoverViewsImageSourcesAndFSPick(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "panel"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "panel", "ok.html"), []byte("<!doctype html><html></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{
		Schema:      ManifestSchemaVersion,
		ID:          "vendor.l4check",
		Version:       "1.0.0",
		Name:          LocalizedText{EnUS: "L4 Check"},
		Entry:         Entry{PanelDir: "panel"},
		Permissions:   []string{"ui:slot", "fs:pick"},
		Contributes: Contributes{
			Views: []ViewContribution{
				{ID: "v1", Location: "sidebar", Title: LocalizedText{EnUS: "V1"}, Entry: "missing-view.html"},
			},
			ImageSources: []ImageSourceContribution{
				{ID: "img1", Title: LocalizedText{EnUS: "Img1"}, Entry: "missing-img.html"},
				{ID: "native-img", Title: LocalizedText{EnUS: "Native"}, Native: "macos"},
			},
		},
	}
	raw, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	report := ScanDirectory(dir, "", ScanOptions{})
	var missing []string
	for _, f := range report.HardFindings {
		if f.Check == "missing-entry" {
			missing = append(missing, f.Target)
		}
	}
	if !slices.Contains(missing, "panel/missing-view.html") || !slices.Contains(missing, "panel/missing-img.html") {
		t.Fatalf("missing-entry findings = %v, want both view and imageSource entries flagged", missing)
	}

	risks := ManifestRisks(manifest, TierL4)
	if !slices.Contains(risks, RiskUI) || !slices.Contains(risks, RiskFiles) {
		t.Fatalf("ManifestRisks = %v, want RiskUI and RiskFiles", risks)
	}

	title, detail := describePermission("fs:pick")
	if title.EnUS == "fs:pick" || detail.ZhCN == "" {
		t.Fatalf("describePermission(fs:pick) fell back to default: %+v / %+v", title, detail)
	}
}

func TestAuthorizeAllChargesRateLimitOnceForMultiPermAndSupervisorRPC(t *testing.T) {
	reg := NewRegistry(nil)
	manifest := Manifest{
		ID:          "vendor.rate",
		Version:     "1.0.0",
		Name:        LocalizedText{EnUS: "Rate Test"},
		Permissions: []string{"vm:read", "log:read", "ui:notify"},
	}
	if err := reg.Register(PluginDef{
		Manifest: manifest,
		Source:   SourceBuiltin,
		Desired:  true,
		Activate: func(context.Context, *Scope) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	reg.Reconcile(context.Background())

	broker := NewBroker(PluginsLayout{Root: t.TempDir()}, reg, nil)

	// Multi-permission method (2 static perms) should consume exactly 1 token.
	for i := 0; i < hostCallsPerSecond; i++ {
		if err := broker.AuthorizeAll("vendor.rate", "host/vm.telemetry", []string{"vm:read", "log:read"}); err != nil {
			t.Fatalf("call %d/%d rejected early (double-charged?): %v", i+1, hostCallsPerSecond, err)
		}
	}
	if err := broker.AuthorizeAll("vendor.rate", "host/vm.telemetry", []string{"vm:read", "log:read"}); err == nil {
		t.Fatal("call above rate limit was accepted")
	}

	// Supervisor reverse RPC for broker-owned host/notify should also charge 1 token, not 2.
	broker2 := NewBroker(PluginsLayout{Root: t.TempDir()}, reg, nil)
	sup := NewSidecarSupervisor(SidecarOptions{PluginID: "vendor.rate", Broker: broker2, Registry: reg})
	hostRead, pluginWrite := net.Pipe()
	pluginRead, hostWrite := net.Pipe()
	hostConn := sidecarproc.NewRPCConn(hostRead, hostWrite)
	pluginConn := sidecarproc.NewRPCConn(pluginRead, pluginWrite)
	t.Cleanup(func() {
		hostConn.Close()
		pluginConn.Close()
	})
	sup.registerReverseHostAPI(hostConn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := 0; i < hostCallsPerSecond; i++ {
		var out pluginproto.OKResult
		if err := pluginConn.Call(ctx, "host/notify", pluginproto.NotifyParams{Title: "t", Body: "b"}, &out); err != nil {
			t.Fatalf("host/notify call %d/%d failed early (double-charged?): %v", i+1, hostCallsPerSecond, err)
		}
	}
	if err := pluginConn.Call(ctx, "host/notify", pluginproto.NotifyParams{Title: "t", Body: "b"}, nil); err == nil {
		t.Fatal("host/notify call above rate limit was accepted")
	}
}

func TestDownloaderProgressHubThrottlesBoundsAndDropsLateFrames(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	hub := newDownloaderProgressHub()
	hub.now = func() time.Time { return now }

	var got []downloader.Progress
	id, unregister := hub.register(func(p downloader.Progress) {
		got = append(got, p)
	})

	send := func(done, total int64, msg string) {
		raw, _ := json.Marshal(map[string]any{
			"download_id": id,
			"done":        done,
			"total":       total,
			"speed_bps":   -10.0,
			"connections": -2,
			"message":     msg,
		})
		if _, err := hub.handleRPC(context.Background(), raw); err != nil {
			t.Fatalf("handleRPC: %v", err)
		}
	}

	// First frame emits, clamps negatives, strips controls and bounds message length.
	send(-5, 100, strings.Repeat("a", 300)+"\n")
	// Immediate second intermediate frame within minInterval is throttled.
	now = now.Add(10 * time.Millisecond)
	send(20, 100, "throttled")
	// Final frame (done >= total) bypasses throttle once; duplicate terminal frames are dropped.
	now = now.Add(10 * time.Millisecond)
	send(100, 100, "done")
	now = now.Add(time.Second)
	send(100, 100, "duplicate-done")
	// Late frame after unregister is dropped.
	unregister()
	now = now.Add(time.Second)
	send(100, 100, "late")

	if len(got) != 2 {
		t.Fatalf("received %d frames, want 2: %+v", len(got), got)
	}
	if got[0].Done != 0 || got[0].SpeedBPS != 0 || got[0].Connections != 0 || len(got[0].Message) != downloaderProgressMaxMessage {
		t.Fatalf("first frame not clamped/bounded: %+v", got[0])
	}
	if got[1].Done != 100 || got[1].Message != "done" {
		t.Fatalf("final frame = %+v", got[1])
	}
}

func TestDownloaderProgressHubConcurrentTerminalAndUnregister(t *testing.T) {
	hub := newDownloaderProgressHub()
	var (
		closed        atomic.Bool
		terminalCount atomic.Int32
		lateInvoke    atomic.Bool
	)
	id, unregister := hub.register(func(p downloader.Progress) {
		if closed.Load() {
			lateInvoke.Store(true)
		}
		if p.Total > 0 && p.Done >= p.Total {
			terminalCount.Add(1)
		}
	})
	raw, _ := json.Marshal(map[string]any{"download_id": id, "done": 100, "total": 100, "message": "done"})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = hub.handleRPC(context.Background(), raw)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		unregister()
		closed.Store(true)
	}()
	wg.Wait()
	if lateInvoke.Load() {
		t.Fatal("callback ran after unregister completed")
	}
	if terminalCount.Load() > 1 {
		t.Fatalf("delivered %d terminal frames, want <= 1", terminalCount.Load())
	}
}

// TestReverseHostAPIDoesNotDeadlockWhenInUseProbeReentersStartMu verifies that
// a guest-driver plugin calling host/audit synchronously during
// plugin/initialize does not deadlock when Registry has an in-use checker that
// calls back into the Sidecar supervisor (acquiring startMu).
func TestReverseHostAPIDoesNotDeadlockWhenInUseProbeReentersStartMu(t *testing.T) {
	reg := NewRegistry(nil)
	manifest := Manifest{
		ID:      "vendor.driver",
		Version: "1.0.0",
		Name:    LocalizedText{EnUS: "Driver"},
		Contributes: Contributes{
			GuestDrivers: []GuestDriverContribution{{ID: "vendor.driver.vm", Name: LocalizedText{EnUS: "VM"}}},
		},
	}
	if err := reg.Register(PluginDef{
		Manifest: manifest,
		Source:   SourceBuiltin,
		Desired:  true,
		Activate: func(context.Context, *Scope) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	reg.Reconcile(context.Background())

	broker := NewBroker(PluginsLayout{Root: t.TempDir()}, reg, nil)
	sup := NewSidecarSupervisor(SidecarOptions{PluginID: "vendor.driver", Broker: broker, Registry: reg})
	reg.SetInUseChecker(func(pluginID string) (bool, string, error) {
		// Simulates driver/list probing the Sidecar while startMu is held during handshake.
		sup.startMu.Lock()
		sup.startMu.Unlock()
		return false, "", nil
	})

	hostRead, pluginWrite := net.Pipe()
	pluginRead, hostWrite := net.Pipe()
	hostConn := sidecarproc.NewRPCConn(hostRead, hostWrite)
	pluginConn := sidecarproc.NewRPCConn(pluginRead, pluginWrite)
	t.Cleanup(func() {
		hostConn.Close()
		pluginConn.Close()
	})
	sup.registerReverseHostAPI(hostConn)

	// Simulate Sidecar handshake holding startMu while plugin/initialize calls host/audit.
	sup.startMu.Lock()
	defer sup.startMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var out pluginproto.OKResult
	if err := pluginConn.Call(ctx, "host/audit", pluginproto.AuditParams{Message: "init"}, &out); err != nil {
		t.Fatalf("host/audit during startMu deadlock check failed: %v", err)
	}
}

// TestOnStartupHandshakeHostAuditAllowedBeforeStateActive verifies that an
// onStartup plugin can call host/audit synchronously during Activate (while its
// state is still StateOff with Desired=true) without failing activation, while
// disabled or unapproved plugins are still rejected.
func TestOnStartupHandshakeHostAuditAllowedBeforeStateActive(t *testing.T) {
	reg := NewRegistry(nil)
	broker := NewBroker(PluginsLayout{Root: t.TempDir()}, reg, nil)

	var sup *SidecarSupervisor
	manifest := Manifest{
		ID:      "vendor.onstartup",
		Version: "1.0.0",
		Name:    LocalizedText{EnUS: "OnStartup"},
	}
	if err := reg.Register(PluginDef{
		Manifest: manifest,
		Source:   SourceBuiltin,
		Desired:  true,
		Activate: func(ctx context.Context, _ *Scope) error {
			// Verify state is not yet StateActive during Activate.
			if st := reg.StateOf("vendor.onstartup"); st != StateOff {
				t.Errorf("state during Activate = %s, want off", st)
			}
			hostRead, pluginWrite := net.Pipe()
			pluginRead, hostWrite := net.Pipe()
			hostConn := sidecarproc.NewRPCConn(hostRead, hostWrite)
			pluginConn := sidecarproc.NewRPCConn(pluginRead, pluginWrite)
			defer hostConn.Close()
			defer pluginConn.Close()

			sup = NewSidecarSupervisor(SidecarOptions{PluginID: "vendor.onstartup", Broker: broker, Registry: reg})
			sup.registerReverseHostAPI(hostConn)

			var out pluginproto.OKResult
			return pluginConn.Call(ctx, "host/audit", pluginproto.AuditParams{Message: "startup-init"}, &out)
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(PluginDef{
		Manifest: Manifest{ID: "vendor.disabled", Version: "1.0.0", Name: LocalizedText{EnUS: "Disabled"}},
		Source:   SourceBuiltin,
		Desired:  false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(PluginDef{
		Manifest:      Manifest{ID: "vendor.unapproved", Version: "1.0.0", Name: LocalizedText{EnUS: "Unapproved"}},
		Source:        SourceLocal,
		Desired:       true,
		NeedsApproval: true,
	}); err != nil {
		t.Fatal(err)
	}

	reg.Reconcile(context.Background())
	if st := reg.StateOf("vendor.onstartup"); st != StateActive {
		t.Fatalf("onStartup plugin state = %s, want active (host/audit during Activate failed?)", st)
	}
	if err := broker.AllowStartupOrActive("vendor.disabled", "host/audit"); err == nil {
		t.Fatal("disabled plugin was allowed to call host/audit")
	}
	if err := broker.AllowStartupOrActive("vendor.unapproved", "host/audit"); err == nil {
		t.Fatal("unapproved plugin was allowed to call host/audit")
	}

	// Also verify dependency recovery: a plugin waiting in StatePending must be
	// rejected while pending, then allowed during Activate once its dependency becomes ready.
	var sawPendingDuringActivate bool
	if err := reg.Register(PluginDef{
		Manifest: Manifest{
			ID:       "vendor.dependent",
			Version:  "1.0.0",
			Name:     LocalizedText{EnUS: "Dependent"},
			Requires: []ServiceRequirement{{Service: "vendor.dep.svc"}},
		},
		Source:  SourceBuiltin,
		Desired: true,
		Activate: func(ctx context.Context, _ *Scope) error {
			if reg.StateOf("vendor.dependent") == StatePending {
				sawPendingDuringActivate = true
			}
			hostRead, pluginWrite := net.Pipe()
			pluginRead, hostWrite := net.Pipe()
			hostConn := sidecarproc.NewRPCConn(hostRead, hostWrite)
			pluginConn := sidecarproc.NewRPCConn(pluginRead, pluginWrite)
			defer hostConn.Close()
			defer pluginConn.Close()

			depSup := NewSidecarSupervisor(SidecarOptions{PluginID: "vendor.dependent", Broker: broker, Registry: reg})
			depSup.registerReverseHostAPI(hostConn)

			var out pluginproto.OKResult
			return pluginConn.Call(ctx, "host/audit", pluginproto.AuditParams{Message: "pending-recovery-init"}, &out)
		},
	}); err != nil {
		t.Fatal(err)
	}
	reg.Reconcile(context.Background())
	if st := reg.StateOf("vendor.dependent"); st != StatePending {
		t.Fatalf("dependent initial state = %s, want pending", st)
	}
	if err := broker.AllowStartupOrActive("vendor.dependent", "host/audit"); err == nil {
		t.Fatal("pending (not activating) plugin was allowed to call host/audit")
	}

	// Now provide the missing dependency and reconcile: activation runs from StatePending.
	if err := reg.Register(PluginDef{
		Manifest: Manifest{
			ID:       "vendor.provider",
			Version:  "1.0.0",
			Name:     LocalizedText{EnUS: "Provider"},
			Provides: []ServiceProvision{{Service: "vendor.dep.svc", Version: "1.0.0"}},
		},
		Source:  SourceBuiltin,
		Desired: true,
		Activate: func(_ context.Context, sc *Scope) error {
			sc.Provide("vendor.dep.svc", "1.0.0", struct{}{})
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	reg.Reconcile(context.Background())
	if !sawPendingDuringActivate {
		t.Fatal("expected dependent plugin to enter Activate from StatePending")
	}
	if st := reg.StateOf("vendor.dependent"); st != StateActive {
		t.Fatalf("dependent state after dependency recovery = %s, want active", st)
	}
}
