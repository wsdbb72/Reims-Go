package plugin

import "strings"

// Risk categories summarize what a plugin can do in words a user can weigh
// before enabling it. IDs are stable; the GUI and CLI translate them.
const (
	RiskNative     = "native"     // ships a native executable with the user's full account rights
	RiskBackground = "background" // keeps code running in the background
	RiskNetwork    = "network"    // talks to the network
	RiskFiles      = "files"      // reads or writes files outside its own data folder
	RiskVM         = "vm"         // starts, stops or drives virtual machines
	RiskClipboard  = "clipboard"  // reads or writes the system clipboard
	RiskInput      = "input"      // intercepts or rewrites keyboard and mouse input
	RiskUI         = "ui"         // changes the interface the user sees
)

// riskOrder lists categories from most to least consequential.
var riskOrder = []string{
	RiskNative, RiskBackground, RiskNetwork, RiskFiles,
	RiskVM, RiskClipboard, RiskInput, RiskUI,
}

// ManifestRisks derives risk categories from a manifest's execution tier,
// permissions and contributions. Built-in plugins ship with the app and
// report none.
func ManifestRisks(m Manifest, tier Tier) []string {
	if tier == TierBuiltin {
		return nil
	}
	set := map[string]bool{}
	addTierRisks(set, tier)
	for _, p := range m.Permissions {
		addPermissionRisks(set, p)
	}
	c := m.Contributes
	if len(c.Themes) > 0 || len(c.UIScripts) > 0 || len(c.Locales) > 0 || len(c.Panels) > 0 ||
		len(c.Views) > 0 || len(c.ImageSources) > 0 ||
		len(c.Menus) > 0 || len(c.VMCards) > 0 || len(c.StatusItems) > 0 || len(c.SettingsPages) > 0 ||
		strings.TrimSpace(m.L10n) != "" {
		set[RiskUI] = true
	}
	if len(c.Hooks) > 0 {
		set[RiskBackground] = true
	}
	if len(c.InputFilters) > 0 {
		set[RiskInput] = true
	}
	if len(c.GuestDrivers) > 0 || len(c.RuntimeKinds) > 0 {
		set[RiskVM] = true
	}
	if len(c.RuntimeSources) > 0 || len(c.Downloaders) > 0 {
		set[RiskNetwork] = true
	}
	return orderedRisks(set)
}

// EstimateMarketRisks estimates risk categories for a market listing from its
// declared kind, tier and permissions, before anything is downloaded. The
// installed manifest is authoritative once the package is on disk.
func EstimateMarketRisks(tier Tier, kind string, permissions []string) []string {
	set := map[string]bool{}
	addTierRisks(set, tier)
	for _, p := range permissions {
		addPermissionRisks(set, p)
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "theme", "locale":
		set[RiskUI] = true
	case "driver", "runtime":
		set[RiskVM] = true
	}
	return orderedRisks(set)
}

func addTierRisks(set map[string]bool, tier Tier) {
	switch tier {
	case TierL3:
		set[RiskNative] = true
		set[RiskBackground] = true
		set[RiskNetwork] = true
		set[RiskFiles] = true
	case TierL2:
		set[RiskBackground] = true
	case TierL4:
		set[RiskUI] = true
	}
}

func addPermissionRisks(set map[string]bool, perm string) {
	p := strings.TrimSpace(perm)
	if strings.HasPrefix(p, "net:") && len(p) > len("net:") {
		set[RiskNetwork] = true
		return
	}
	switch p {
	case "runtime:source":
		set[RiskNetwork] = true
	case "fs:vm_dir", "fs:shared", "fs:pick":
		set[RiskFiles] = true
	case "vm:control", "vm:screen", "qmp:write", "driver:vm", "runtime:provider", "process:spawn", "vm:intent":
		set[RiskVM] = true
	case "host:clipboard":
		set[RiskClipboard] = true
	case "input:filter":
		set[RiskInput] = true
	case "ui:script":
		set[RiskUI] = true
		set[RiskBackground] = true
	case "ui:slot":
		set[RiskUI] = true
	}
}

func orderedRisks(set map[string]bool) []string {
	var out []string
	for _, id := range riskOrder {
		if set[id] {
			out = append(out, id)
		}
	}
	return out
}
