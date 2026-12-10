package plugin

import (
	"errors"
	"fmt"

	"github.com/Nwflower/reims-go/pkg/pluginproto"
)

// CheckActive verifies that pluginID is registered, active (or degraded), and
// has no pending high-risk permission approval, without consuming a rate token.
func (b *Broker) CheckActive(pluginID string) (PluginInfo, error) {
	if b.reg == nil {
		return PluginInfo{}, errors.New("registry unavailable")
	}
	info, ok := b.reg.Info(pluginID)
	if !ok {
		return PluginInfo{}, fmt.Errorf("unknown plugin %q", pluginID)
	}
	if info.State != StateActive && info.State != StateDegraded {
		return PluginInfo{}, fmt.Errorf("plugin %q is not active (state=%s)", pluginID, info.State)
	}
	if info.NeedsApproval {
		b.Audit(pluginID, "DENY", "unapproved plugin attempted Host API")
		return PluginInfo{}, fmt.Errorf("plugin %q requires high-risk permission approval", pluginID)
	}
	return info, nil
}

func (b *Broker) checkPermission(info PluginInfo, pluginID, perm string) error {
	if ClassifyPermission(perm) == PermForbidden {
		b.Audit(pluginID, "DENY", fmt.Sprintf("forbidden permission %q", perm))
		return fmt.Errorf("permission %q does not exist or is forbidden", perm)
	}
	declared := false
	for _, p := range info.Permissions {
		if p.Name == perm {
			declared = true
			break
		}
	}
	if !declared {
		b.Audit(pluginID, "DENY", fmt.Sprintf("undeclared permission %q", perm))
		return fmt.Errorf("plugin %q lacks permission %q", pluginID, perm)
	}
	if ClassifyPermission(perm) == PermHigh && info.Source != SourceBuiltin && info.Source != SourceBundled {
		approved := false
		for _, ap := range info.ApprovedPermissions {
			if ap == perm {
				approved = true
				break
			}
		}
		if !approved {
			b.Audit(pluginID, "DENY", fmt.Sprintf("unapproved high-risk permission %q", perm))
			return fmt.Errorf("plugin %q has not approved high-risk permission %q", pluginID, perm)
		}
	}
	return nil
}

func (b *Broker) consumeRate(pluginID, tag string) error {
	if !b.allowRate(pluginID) {
		b.Audit(pluginID, "RATE_LIMIT", tag)
		return fmt.Errorf("plugin %q exceeded Host API rate limit", pluginID)
	}
	return nil
}

// Authorize verifies that pluginID is active, holds perm (and has approved it
// when high risk), and is within its rate limit (§7.1, §7.3).
func (b *Broker) Authorize(pluginID, perm string) error {
	if ClassifyPermission(perm) == PermForbidden {
		b.Audit(pluginID, "DENY", fmt.Sprintf("forbidden permission %q", perm))
		return fmt.Errorf("permission %q does not exist or is forbidden", perm)
	}
	info, err := b.CheckActive(pluginID)
	if err != nil {
		return err
	}
	if err := b.checkPermission(info, pluginID, perm); err != nil {
		return err
	}
	return b.consumeRate(pluginID, perm)
}

// AuthorizeAll checks every static permission in perms for one Host API RPC and
// charges the plugin's rate-limit bucket at most once per request. Methods whose
// only permission is pluginproto.OriginPermission defer rate charging to
// AuthorizeNetOrigin once the target URL is parsed.
func (b *Broker) AuthorizeAll(pluginID, method string, perms []string) error {
	info, err := b.CheckActive(pluginID)
	if err != nil {
		return err
	}
	hasOrigin := false
	staticCount := 0
	for _, perm := range perms {
		if perm == pluginproto.OriginPermission {
			hasOrigin = true
			continue
		}
		staticCount++
		if err := b.checkPermission(info, pluginID, perm); err != nil {
			return err
		}
	}
	if hasOrigin && staticCount == 0 {
		return nil
	}
	tag := method
	if tag == "" {
		tag = "host_api"
	}
	return b.consumeRate(pluginID, tag)
}
