package app

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nwflower/reims-go/internal/config"
	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/plugin"
)

func TestPanelVMViewOmitsHostPaths(t *testing.T) {
	view := panelVMView(driver.VMInfo{Name: "mac", DriverID: "builtin.macos", State: "running", Directory: "secret-dir", DiskPath: "secret-disk", SSHPort: 2222})
	for _, key := range []string{"directory", "disk_path", "ssh_port"} {
		if _, exists := view[key]; exists {
			t.Fatalf("%s leaked in VM view: %#v", key, view)
		}
	}
	if view["phase"] != "normal" || view["vm"] != "builtin.macos:mac" {
		t.Fatalf("VM view = %#v", view)
	}
}

func TestPanelBridgeViewsAndForm(t *testing.T) {
	a := newPanelBridgeTestApp(t, "ui:slot")
	result, err := a.PanelBridgeCall("vendor.panel", "ui.openView", map[string]any{"view": "console"})
	if err != nil {
		t.Fatal(err)
	}
	if view := result.(plugin.ViewContribution); view.Location != "sidebar" || view.ID != "console" || view.PluginID != "vendor.panel" {
		t.Fatalf("openView = %+v", view)
	}
	if _, err := a.PanelBridgeCall("vendor.panel", "ui.openView", map[string]any{"view": "other"}); err == nil {
		t.Fatal("unknown view was accepted")
	}
	if _, err := a.PanelBridgeCall("vendor.panel", "ui.setTitle", map[string]any{"title": "Live console"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.PanelBridgeCall("vendor.panel", "ui.setBadge", map[string]any{"text": "3", "tone": "warn"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.PanelBridgeCall("vendor.panel", "ui.setBadge", map[string]any{"text": "Working", "tone": "busy"}); err != nil {
		t.Fatal(err)
	}
	schema := map[string]any{"properties": map[string]any{
		"name":  map[string]any{"type": "string"},
		"count": map[string]any{"type": "integer", "minimum": 0, "maximum": 10},
	}}
	result, err = a.PanelBridgeCall("vendor.panel", "ui.showForm", map[string]any{
		"title": "Create item", "schema": schema, "values": map[string]any{"name": "demo"},
	})
	if err != nil {
		t.Fatal(err)
	}
	form := result.(panelFormRequest)
	if form.Values["name"] != "demo" || form.Schema.Properties["count"].Type != "integer" {
		t.Fatalf("form = %+v", form)
	}
	if _, err := a.PanelBridgeCall("vendor.panel", "ui.showForm", map[string]any{
		"title": "Invalid", "schema": schema, "values": map[string]any{"count": 11.0},
	}); err == nil {
		t.Fatal("out-of-range form value was accepted")
	}
}

func TestPanelBridgeSettings(t *testing.T) {
	a := newPanelBridgeTestApp(t)
	for _, method := range []string{"settings.get", "settings.set"} {
		if _, err := a.PanelBridgeCall("vendor.panel", method, map[string]any{"vm": "unknown"}); err == nil || !strings.Contains(err.Error(), `lacks permission "vm:read"`) {
			t.Fatalf("%s resolved the VM without vm:read: %v", method, err)
		}
	}
	result, err := a.PanelBridgeCall("vendor.panel", "settings.get", map[string]any{"key": "mode"})
	if err != nil {
		t.Fatal(err)
	}
	if got := result.(map[string]any); got["value"] != "dev" || got["configured"] != false {
		t.Fatalf("schema default was treated as configured: %#v", got)
	}
	if _, err := a.PanelBridgeCall("vendor.panel", "settings.set", map[string]any{"key": "secret", "value": "plain-text"}); err != nil {
		t.Fatal(err)
	}
	result, err = a.PanelBridgeCall("vendor.panel", "settings.get", map[string]any{"key": "secret"})
	if err != nil {
		t.Fatal(err)
	}
	secret := result.(map[string]any)
	if secret["value"] != "••••••••" || secret["secret"] != true {
		t.Fatalf("secret was not masked: %#v", secret)
	}
	if _, err := a.PanelBridgeCall("vendor.panel", "settings.set", map[string]any{"values": map[string]any{
		"enabled": false, "count": 4.0, "mode": "prod",
	}}); err != nil {
		t.Fatal(err)
	}
	result, err = a.PanelBridgeCall("vendor.panel", "settings.get", map[string]any{"key": "count"})
	if err != nil {
		t.Fatal(err)
	}
	if got := result.(map[string]any); got["value"] != 4.0 || got["configured"] != true {
		t.Fatalf("count = %#v", got)
	}
	for name, params := range map[string]map[string]any{
		"range":    {"key": "count", "value": 11.0},
		"scope":    {"key": "vm_only", "value": true},
		"required": {"key": "required", "value": ""},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := a.PanelBridgeCall("vendor.panel", "settings.set", params); err == nil {
				t.Fatal("invalid setting was accepted")
			}
		})
	}
}

func TestPanelBridgeTaskLifecycleAndOwnership(t *testing.T) {
	a := newPanelBridgeTestApp(t, "task:progress")
	t.Cleanup(func() { cancelPluginTasks("vendor.panel") })
	result, err := a.PanelBridgeCall("vendor.panel", "task.start", map[string]any{"title": "Convert document", "cancelable": true})
	if err != nil {
		t.Fatal(err)
	}
	task := result.(Task)
	if task.Kind != "plugin:vendor.panel" || !task.Cancelable {
		t.Fatalf("task = %+v", task)
	}
	result, err = a.PanelBridgeCall("vendor.panel", "task.update", map[string]any{"id": task.ID, "done": 2.0, "total": 10.0})
	if err != nil {
		t.Fatal(err)
	}
	if updated := result.(Task); updated.Percent != 20 {
		t.Fatalf("task percent = %v", updated.Percent)
	}
	if _, err := pluginTaskFor("other.plugin", task.ID); err == nil {
		t.Fatal("another plugin passed the task ownership check")
	}
	result, err = a.PanelBridgeCall("vendor.panel", "task.finish", map[string]any{"id": task.ID, "status": "done", "result": "ready"})
	if err != nil || result.(Task).Status != TaskDone {
		t.Fatalf("finish = %+v, %v", result, err)
	}
	result, err = a.PanelBridgeCall("vendor.panel", "task.finish", map[string]any{"id": task.ID, "status": "failed"})
	if err != nil || result.(Task).Status != TaskDone {
		t.Fatalf("idempotent finish changed terminal state: %+v, %v", result, err)
	}
	result, err = a.PanelBridgeCall("vendor.panel", "task.start", map[string]any{"subject": "Cancel me", "cancelable": true})
	if err != nil {
		t.Fatal(err)
	}
	cancelable := result.(Task)
	if err := a.CancelTask(cancelable.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := tasks.get(cancelable.ID); got.Status != TaskCanceled {
		t.Fatalf("canceled task = %+v", got)
	}
}

func TestPanelBridgeFileGrantLifecycle(t *testing.T) {
	a := newPanelBridgeTestApp(t, "fs:pick")
	path := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	grant, err := a.issuePluginFileGrant("vendor.panel", path, false)
	if err != nil {
		t.Fatal(err)
	}
	id := grant["id"].(string)
	result, err := a.PanelBridgeCall("vendor.panel", "file.read", map[string]any{"id": id})
	if err != nil {
		t.Fatal(err)
	}
	if got := result.(map[string]any); got["data"] != "hello" || got["encoding"] != "utf8" || got["size"] != 5 {
		t.Fatalf("read = %#v", got)
	}
	if _, err := a.PanelBridgeCall("other.plugin", "file.read", map[string]any{"id": id}); err == nil {
		t.Fatal("another plugin read the file handle")
	}
	if _, err := a.PanelBridgeCall("vendor.panel", "file.write", map[string]any{"id": id, "data": "no"}); err == nil {
		t.Fatal("read-only handle allowed a write")
	}
	writeGrant, err := a.issuePluginFileGrant("vendor.panel", path, true)
	if err != nil {
		t.Fatal(err)
	}
	writeID := writeGrant["id"].(string)
	encoded := base64.StdEncoding.EncodeToString([]byte("updated"))
	if _, err := a.PanelBridgeCall("vendor.panel", "file.write", map[string]any{"id": writeID, "data": encoded, "encoding": "base64"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "updated" {
		t.Fatalf("updated file = %q, %v", data, err)
	}
	a.revokePluginFiles("vendor.panel")
	if _, err := a.PanelBridgeCall("vendor.panel", "file.read", map[string]any{"id": id}); err == nil {
		t.Fatal("revoked file handle still works")
	}
}

func TestPluginFileGrantsExpireAndAreCapped(t *testing.T) {
	a := &App{}
	path := filepath.Join(t.TempDir(), "note.txt")
	var first string
	for range maxPluginFileGrants {
		grant, err := a.issuePluginFileGrant("vendor.panel", path, true)
		if err != nil {
			t.Fatal(err)
		}
		if first == "" {
			first = grant["id"].(string)
		}
	}
	if _, err := a.issuePluginFileGrant("vendor.panel", path, true); err == nil {
		t.Fatal("plugin exceeded its file grant limit")
	}
	grant := a.hostAPI.pluginFiles[first]
	grant.Expires = time.Now().Add(-time.Minute)
	a.hostAPI.pluginFiles[first] = grant
	if _, err := a.pluginFilePath("vendor.panel", first, true); err == nil {
		t.Fatal("expired file grant was accepted")
	}
	if _, err := a.issuePluginFileGrant("vendor.panel", path, true); err != nil {
		t.Fatal(err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestPanelNetFetchAndRedirectAuthorization(t *testing.T) {
	a := newPanelBridgeTestApp(t, "net:example.com")
	mgr := a.pluginMgr
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/json"}, "Set-Cookie": []string{"secret=1"}},
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			Request:    req,
		}, nil
	})}
	result, err := panelNetFetchWithClient(mgr, "vendor.panel", map[string]any{"url": "https://example.com/data", "responseType": "json"}, client)
	if err != nil {
		t.Fatal(err)
	}
	got := result.(map[string]any)
	if got["json"].(map[string]any)["ok"] != true {
		t.Fatalf("JSON response = %#v", got)
	}
	if _, exists := got["headers"].(map[string]string)["Set-Cookie"]; exists {
		t.Fatal("Set-Cookie leaked to plugin")
	}
	if _, err := panelNetFetchWithClient(mgr, "vendor.panel", map[string]any{"url": "https://other.example/data"}, client); err == nil {
		t.Fatal("undeclared origin was accepted")
	}
	if _, err := panelNetFetchWithClient(mgr, "vendor.panel", map[string]any{"url": "https://example.com", "headers": map[string]any{"Proxy-Authorization": "bad"}}, client); err == nil {
		t.Fatal("proxy credential header was accepted")
	}
	if _, err := panelNetFetchWithClient(mgr, "vendor.panel", map[string]any{"url": "https://example.com", "responseType": "invalid"}, client); err == nil {
		t.Fatal("invalid response type was accepted")
	}
	if requests != 1 {
		t.Fatalf("validation failures issued %d HTTP requests", requests)
	}
	redirects := 0
	redirectClient := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		redirects++
		if redirects == 1 {
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://other.example/data"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Request: req}, nil
	})}
	if _, err := panelNetFetchWithClient(mgr, "vendor.panel", map[string]any{"url": "https://example.com/start"}, redirectClient); err == nil {
		t.Fatal("redirect bypassed origin authorization")
	}

	// Explicit origin syntax (net:https://host:port) must match exact port and still reject plain HTTP.
	originApp := newPanelBridgeTestApp(t, "net:https://api.example.com:8443", "net:http://127.0.0.1")
	if _, err := panelNetFetchWithClient(originApp.pluginMgr, "vendor.panel", map[string]any{"url": "https://api.example.com:8443/v1", "responseType": "json"}, client); err != nil {
		t.Fatalf("explicit origin with port was rejected: %v", err)
	}
	if _, err := panelNetFetchWithClient(originApp.pluginMgr, "vendor.panel", map[string]any{"url": "https://api.example.com:9443/v1"}, client); err == nil {
		t.Fatal("wrong port matched explicit net:https://host:port permission")
	}
	if _, err := panelNetFetchWithClient(originApp.pluginMgr, "vendor.panel", map[string]any{"url": "http://127.0.0.1/local"}, client); err == nil {
		t.Fatal("panel net.fetch allowed plain HTTP loopback URL")
	}
}

func TestPanelBridgeAllowsImageSourceOnlyPlugin(t *testing.T) {
	cfg := config.Default()
	cfg.DataRoot = t.TempDir()
	mgr, err := plugin.NewManager(plugin.ManagerOptions{DataRoot: cfg.DataRoot, HostVersion: "0.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	registerSource := func(id string, src plugin.ImageSourceContribution) {
		def := plugin.PluginDef{
			Manifest: plugin.Manifest{
				ID:      id,
				Version: "1.0.0",
				Name:    plugin.LocalizedText{EnUS: id},
				Entry:   plugin.Entry{PanelDir: "panel"},
				Contributes: plugin.Contributes{
					ImageSources: []plugin.ImageSourceContribution{src},
				},
			},
			Source:  plugin.SourceBuiltin,
			Desired: true,
			Activate: func(_ context.Context, sc *plugin.Scope) error {
				mgr.Registry().RegisterImageSource(sc, src)
				return nil
			},
		}
		if err := mgr.Registry().Register(def); err != nil {
			t.Fatal(err)
		}
	}
	registerSource("vendor.imgsrc", plugin.ImageSourceContribution{ID: "s1", Title: plugin.LocalizedText{EnUS: "S1"}, Entry: "index.html"})
	registerSource("vendor.nativeonly", plugin.ImageSourceContribution{ID: "n1", Title: plugin.LocalizedText{EnUS: "N1"}, Native: "macos"})
	mgr.Registry().Reconcile(context.Background())

	a := &App{cfg: cfg, pluginMgr: mgr}
	if _, err := a.PanelBridgeCall("vendor.imgsrc", "hello", nil); err != nil {
		t.Fatalf("iframe imageSource-only plugin rejected by PanelBridgeCall: %v", err)
	}
	if _, err := a.PanelBridgeCall("vendor.nativeonly", "hello", nil); err == nil {
		t.Fatal("native-only imageSource plugin without iframe should be rejected")
	}
}

func TestPanelEventSubscriptions(t *testing.T) {
	a := newPanelBridgeTestApp(t, "vm:read")
	result, err := a.PanelBridgeCall("vendor.panel", "events.subscribe", map[string]any{"events": []any{"vm.stateChanged", "task.updated"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := result.(map[string]any)["events"].([]string); len(got) != 2 || got[0] != "task.updated" {
		t.Fatalf("subscriptions = %v", got)
	}
	result, err = a.PanelBridgeCall("vendor.panel", "events.unsubscribe", map[string]any{"events": []any{}})
	if err != nil || len(result.(map[string]any)["events"].([]string)) != 0 {
		t.Fatalf("unsubscribe all = %#v, %v", result, err)
	}
	withoutRead := newPanelBridgeTestApp(t)
	if _, err := withoutRead.PanelBridgeCall("vendor.panel", "events.subscribe", map[string]any{"events": []any{"vm.stateChanged"}}); err == nil {
		t.Fatal("vm state subscription succeeded without vm:read")
	}
}

func TestPanelEventsCoverBridgeCatalog(t *testing.T) {
	for name := range plugin.BridgeEventCatalog {
		if _, ok := panelEventPermissions[name]; !ok {
			t.Errorf("published event %s cannot be subscribed to", name)
		}
	}
	if len(panelEventPermissions) != len(plugin.BridgeEventCatalog) {
		t.Errorf("subscribable events = %d, published = %d", len(panelEventPermissions), len(plugin.BridgeEventCatalog))
	}
}

func TestPanelBridgeCannotGrantAIAccess(t *testing.T) {
	a := newPanelBridgeTestApp(t)
	info, ok := a.pluginMgr.Registry().Info("vendor.panel")
	if !ok || info.Settings == nil {
		t.Fatal("test plugin has no settings schema")
	}
	if _, declared := info.Settings.Properties[computerUseAccessSetting]; !declared {
		t.Fatal("test plugin must declare the consent setting")
	}
	for name, params := range map[string]map[string]any{
		"key":    {"key": computerUseAccessSetting, "value": true},
		"values": {"values": map[string]any{"enabled": true, computerUseAccessSetting: true}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := a.PanelBridgeCall("vendor.panel", "settings.set", params); err == nil {
				t.Fatal("plugin page changed the user's AI access consent")
			}
			if a.pluginMgr.SavedBoolSetting("vendor.panel", "", computerUseAccessSetting) {
				t.Fatal("consent was stored")
			}
		})
	}
}

func TestPluginTasksDoNotBlockDataRootSwitch(t *testing.T) {
	a := newPanelBridgeTestApp(t, "task:progress")
	t.Cleanup(func() { cancelPluginTasks("vendor.panel") })
	if _, err := a.PanelBridgeCall("vendor.panel", "task.start", map[string]any{"title": "Index files"}); err != nil {
		t.Fatal(err)
	}
	if hostTaskRunning() {
		t.Fatal("a plugin task counts as host work")
	}
	id := tasks.start("vm-create", "mac", "mac", nil)
	t.Cleanup(func() { tasks.dismiss(id) })
	if !hostTaskRunning() {
		t.Fatal("a VM creation task no longer blocks the switch")
	}
	tasks.finish(id, "", nil)
}
