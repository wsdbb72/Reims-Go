package plugin

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/Nwflower/reims-go/pkg/pluginproto"
)

// CheckActive verifies that pluginID is registered, active (or degraded), and
// has no pending high-risk permission approval, using a read-only registry
// snapshot that never invokes the in-use probe (avoiding Sidecar startMu
// reentrancy deadlocks). Does not consume a rate-limit token.
func (b *Broker) CheckActive(pluginID string) (PluginInfo, error) {
	if b.reg == nil {
		return PluginInfo{}, errors.New("registry unavailable")
	}
	info, ok := b.reg.AuthSnapshot(pluginID)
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

// CheckNetOrigin validates rawURL and verifies that pluginID is active and has
// declared a matching `net:` origin permission, without consuming a rate-limit
// token. Use AuthorizeNetOrigin when a standalone caller also needs rate
// limiting, or pair CheckNetOrigin with AuthorizeAll for multi-URL RPCs.
func (b *Broker) CheckNetOrigin(pluginID, rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("invalid URL %q", rawURL)
	}
	if u.User != nil {
		b.Audit(pluginID, "DENY", "URL with user info")
		return errors.New("URLs with user info are not allowed")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			b.Audit(pluginID, "DENY", "plain HTTP to "+u.Hostname())
			return fmt.Errorf("plain HTTP is only allowed for loopback hosts, not %q", u.Hostname())
		}
	default:
		return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	info, err := b.CheckActive(pluginID)
	if err != nil {
		return err
	}
	for _, p := range info.Permissions {
		if netPermissionMatches(p.Name, u) {
			return nil
		}
	}
	b.Audit(pluginID, "DENY", "undeclared network origin "+u.Scheme+"://"+u.Host)
	return fmt.Errorf("%w: plugin %q has not declared net:%s://%s", ErrNetOriginNotDeclared, pluginID, u.Scheme, u.Host)
}

// AuthorizeNetOrigin checks that pluginID is active and may reach rawURL, then
// consumes one rate-limit token.
func (b *Broker) AuthorizeNetOrigin(pluginID, rawURL string) error {
	if err := b.CheckNetOrigin(pluginID, rawURL); err != nil {
		return err
	}
	u, _ := url.Parse(strings.TrimSpace(rawURL))
	tag := "net"
	if u != nil && u.Host != "" {
		tag = "net:" + u.Host
	}
	return b.consumeRate(pluginID, tag)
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
// charges the plugin's rate-limit bucket exactly once per request. Origin-gated
// methods (carrying pluginproto.OriginPermission) still charge their single
// per-RPC token here so DNS lookups and confirmation prompts cannot bypass the
// rate limit, and then validate individual URLs via CheckNetOrigin.
func (b *Broker) AuthorizeAll(pluginID, method string, perms []string) error {
	info, err := b.CheckActive(pluginID)
	if err != nil {
		return err
	}
	for _, perm := range perms {
		if perm == pluginproto.OriginPermission {
			continue
		}
		if err := b.checkPermission(info, pluginID, perm); err != nil {
			return err
		}
	}
	tag := method
	if tag == "" {
		tag = "host_api"
	}
	return b.consumeRate(pluginID, tag)
}

// AllowStartupOrActive authorizes zero-permission supervisor calls (such as
// host/audit and host/vm.isRunning) that an onStartup Sidecar may invoke
// synchronously while Registry.activateEntry is running (from either StateOff
// or StatePending after dependency recovery). Reads activation phase and state
// atomically under one read lock without triggering the in-use probe, and
// consumes one rate-limit token.
func (b *Broker) AllowStartupOrActive(pluginID, method string) error {
	if b.reg == nil {
		return errors.New("registry unavailable")
	}
	info, activating, ok := b.reg.authSnapshotWithPhase(pluginID)
	if !ok {
		return fmt.Errorf("unknown plugin %q", pluginID)
	}
	if info.NeedsApproval {
		b.Audit(pluginID, "DENY", "unapproved plugin attempted Host API")
		return fmt.Errorf("plugin %q requires high-risk permission approval", pluginID)
	}
	if info.State != StateActive && info.State != StateDegraded && !activating {
		return fmt.Errorf("plugin %q is not active (state=%s)", pluginID, info.State)
	}
	tag := method
	if tag == "" {
		tag = "host_api"
	}
	return b.consumeRate(pluginID, tag)
}
