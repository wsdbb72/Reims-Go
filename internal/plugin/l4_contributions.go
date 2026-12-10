package plugin

import "strings"

// L4Entry describes one sandboxed iframe UI entry point declared by a plugin
// manifest (panels, views, or iframe-backed image sources).
type L4Entry struct {
	Kind  string // "panel" | "view" | "imageSource"
	ID    string
	Entry string
}

// ManifestL4Entries returns every iframe-backed L4 entry declared by m.
// Native image sources (Native != "") are host-rendered and omitted here.
func ManifestL4Entries(m Manifest) []L4Entry {
	var out []L4Entry
	for _, panel := range m.Contributes.Panels {
		if entry := strings.TrimSpace(panel.Entry); entry != "" {
			out = append(out, L4Entry{Kind: "panel", ID: panel.ID, Entry: entry})
		}
	}
	for _, view := range m.Contributes.Views {
		if entry := strings.TrimSpace(view.Entry); entry != "" {
			out = append(out, L4Entry{Kind: "view", ID: view.ID, Entry: entry})
		}
	}
	for _, src := range m.Contributes.ImageSources {
		if strings.TrimSpace(src.Native) != "" {
			continue
		}
		if entry := strings.TrimSpace(src.Entry); entry != "" {
			out = append(out, L4Entry{Kind: "imageSource", ID: src.ID, Entry: entry})
		}
	}
	return out
}

// HasActiveL4Surface reports whether pluginID currently owns an active
// sandboxed L4 iframe surface (panel, view, or iframe-backed image source).
func (r *Registry) HasActiveL4Surface(pluginID string) bool {
	for _, p := range r.Panels("") {
		if p.PluginID == pluginID {
			return true
		}
	}
	for _, v := range r.Views("") {
		if v.PluginID == pluginID {
			return true
		}
	}
	for _, src := range r.ImageSources() {
		if src.PluginID == pluginID && strings.TrimSpace(src.Native) == "" && strings.TrimSpace(src.Entry) != "" {
			return true
		}
	}
	return false
}

// AuthSnapshot returns a read-only snapshot of pluginID's authorization fields
// (state, source, approval status, declared and approved permissions) under a
// single read lock without invoking the in-use probe (which may RPC back into
// a starting Sidecar and deadlock on startMu).
func (r *Registry) AuthSnapshot(pluginID string) (PluginInfo, bool) {
	info, _, ok := r.authSnapshotWithPhase(pluginID)
	return info, ok
}

func (r *Registry) authSnapshotWithPhase(pluginID string) (PluginInfo, bool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[pluginID]
	if !ok {
		return PluginInfo{}, false, false
	}
	return r.entryToInfoLocked(e), e.activating, true
}

func (r *Registry) setActivating(pluginID string, active bool) {
	r.mu.Lock()
	if e, ok := r.entries[pluginID]; ok {
		e.activating = active
	}
	r.mu.Unlock()
}
