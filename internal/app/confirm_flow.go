package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/plugin"
	"github.com/Nwflower/reims-go/pkg/pluginproto"
)

var (
	confirmPromptTimeout         = 2 * time.Minute
	protectedPhaseDenialCooldown = 30 * time.Second
)

// ConfirmResolvedEvent notifies the desktop window when a pending confirmation
// prompt closes (answered, timed out, or canceled) so stale modals never linger.
type ConfirmResolvedEvent struct {
	ID     string `json:"id"`
	Reason string `json:"reason,omitempty"`
}

// ConfirmPrompt describes a host-native confirmation dialog shown for
// `host/ui.confirm`, #105 protected-phase authorization, or custom download mirrors.
type ConfirmPrompt struct {
	ID                   string `json:"id"`
	Kind                 string `json:"kind"` // "generic" | "protected_phase" | "custom_mirror"
	PluginID             string `json:"plugin_id"`
	PluginName           string `json:"plugin_name"`
	Publisher            string `json:"publisher,omitempty"`
	Trust                string `json:"trust,omitempty"`
	VM                   string `json:"vm,omitempty"`
	VMName               string `json:"vm_name,omitempty"`
	Phase                string `json:"phase,omitempty"`
	Title                string `json:"title"`
	Message              string `json:"message"`
	ConfirmLabel         string `json:"confirm_label,omitempty"`
	CancelLabel          string `json:"cancel_label,omitempty"`
	Danger               bool   `json:"danger,omitempty"`
	AllowDurationChoice  bool   `json:"allow_duration_choice,omitempty"`
	DefaultDurationMin   int    `json:"default_duration_minutes,omitempty"`
	PreferUntilPhaseExit bool   `json:"prefer_until_phase_exit,omitempty"`
	Origin               string `json:"origin,omitempty"`
}

// ConfirmResolution carries the user's answer from the desktop confirmation dialog.
type ConfirmResolution struct {
	Approved        bool   `json:"approved"`
	DurationMinutes int    `json:"duration_minutes,omitempty"`
	UntilPhaseExit  bool   `json:"until_phase_exit,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

type phaseGrantKey struct {
	pluginID string
	vmKey    string
}

type protectedPhaseGrant struct {
	pluginID       string
	vmKey          string
	phase          string
	grantedAt      time.Time
	expiresAt      time.Time
	untilPhaseExit bool
	denied         bool
}

func (g protectedPhaseGrant) isActive(now time.Time) bool {
	if g.denied {
		return false
	}
	if g.untilPhaseExit {
		return true
	}
	return !g.expiresAt.IsZero() && now.Before(g.expiresAt)
}

func (g protectedPhaseGrant) isDeniedActive(now time.Time) bool {
	if !g.denied {
		return false
	}
	return g.expiresAt.IsZero() || now.Before(g.expiresAt)
}

func (g protectedPhaseGrant) remainingSeconds(now time.Time) int {
	if !g.isActive(now) || g.untilPhaseExit {
		return 0
	}
	rem := int(time.Until(g.expiresAt).Seconds())
	if rem < 0 {
		return 0
	}
	return rem
}

func (a *App) confirmHostHandlers(mgr *plugin.Manager, pluginID string) map[string]plugin.RPCRequestHandler {
	if mgr == nil || mgr.Broker() == nil {
		return nil
	}
	broker := mgr.Broker()
	return map[string]plugin.RPCRequestHandler{
		"host/ui.confirm": a.hostAPISvc().hostMethod(mgr, pluginID, "host/ui.confirm", func(ctx context.Context, raw json.RawMessage) (any, error) {
			req, err := decodeHostParams[pluginproto.ConfirmParams](mgr, pluginID, "host/ui.confirm", raw)
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(req.Title) == "" && strings.TrimSpace(req.Message) == "" {
				return nil, errors.New("title or message is required")
			}
			kind := "generic"
			var vmKeyStr, vmName string
			if strings.TrimSpace(req.VM) != "" {
				if info, err := a.resolveComputerUseVMInfo(req.VM); err == nil {
					vmKeyStr = info.Ref().Key()
					vmName = info.Name
				} else {
					vmKeyStr = strings.TrimSpace(req.VM)
					vmName = vmNameFromKey(vmKeyStr)
				}
			}
			phase := strings.TrimSpace(req.ProtectedPhase)
			var prompt ConfirmPrompt
			if phase == driver.PhaseInstaller || phase == driver.PhaseRecovery {
				if strings.TrimSpace(req.VM) == "" {
					return nil, errors.New("vm is required for protected_phase confirmation")
				}
				vmInfo, err := a.resolveComputerUseVMInfo(req.VM)
				if err != nil {
					return nil, err
				}
				kind = "protected_phase"
				vmKeyStr = vmInfo.Ref().Key()
				vmName = vmInfo.Name
				// Never allow plugins to spoof the #105 protected-phase dialog title,
				// message, button labels, or danger flag; always render the host's
				// canonical warning prompt.
				prompt = a.buildProtectedPhasePrompt(pluginID, vmInfo, phase, req.PreferUntilPhaseExit)
				if req.DefaultDurationMin > 0 {
					prompt.DefaultDurationMin = req.DefaultDurationMin
				}
			} else {
				prompt = ConfirmPrompt{
					Kind:                 kind,
					VM:                   vmKeyStr,
					VMName:               vmName,
					Phase:                phase,
					Title:                strings.TrimSpace(req.Title),
					Message:              strings.TrimSpace(req.Message),
					ConfirmLabel:         strings.TrimSpace(req.ConfirmLabel),
					CancelLabel:          strings.TrimSpace(req.CancelLabel),
					Danger:               req.Danger,
					AllowDurationChoice:  req.AllowDurationChoice,
					DefaultDurationMin:   req.DefaultDurationMin,
					PreferUntilPhaseExit: req.PreferUntilPhaseExit,
				}
			}
			res, err := a.requestHostConfirm(ctx, broker, mgr.Registry(), pluginID, prompt)
			if err != nil {
				if kind == "protected_phase" && vmKeyStr != "" {
					a.handlePluginPermissionDeniedForVM(mgr, pluginID, vmKeyStr, vmName, "confirmation_denied")
				}
				return nil, err
			}
			if kind == "protected_phase" && vmKeyStr != "" {
				if res.Approved {
					a.recordProtectedPhaseGrant(broker, pluginID, vmKeyStr, phase, res.DurationMinutes, res.UntilPhaseExit)
				} else {
					a.recordProtectedPhaseDenial(mgr, broker, pluginID, vmKeyStr, vmName, phase)
				}
			}
			return pluginproto.ConfirmResult{
				Approved:        res.Approved,
				DurationMinutes: res.DurationMinutes,
				UntilPhaseExit:  res.UntilPhaseExit,
				Reason:          res.Reason,
			}, nil
		}),
	}
}

func (a *App) requestHostConfirm(ctx context.Context, broker *plugin.Broker, reg *plugin.Registry, pluginID string, prompt ConfirmPrompt) (ConfirmResolution, error) {
	a.mu.Lock()
	emit := a.confirmEmit
	dismiss := a.confirmDismiss
	hasWindow := a.ctx != nil
	locale := i18n.EffectiveLocale(i18n.Auto)
	if a.cfg != nil {
		locale = i18n.EffectiveLocale(a.cfg.Locale)
	}
	a.mu.Unlock()
	if emit == nil && !hasWindow {
		return ConfirmResolution{}, errors.New("confirmation_unavailable: the desktop window is required to confirm this action")
	}

	prompt.PluginID = pluginID
	if prompt.PluginName == "" {
		prompt.PluginName = pluginID
	}
	if reg != nil {
		if info, found := reg.AuthSnapshot(pluginID); found {
			if name := strings.TrimSpace(info.Name.Get(string(locale))); name != "" {
				prompt.PluginName = name
			}
			prompt.Publisher = info.Publisher
			prompt.Trust = string(info.Trust)
		}
	}

	ch := make(chan ConfirmResolution, 1)
	a.confirmMu.Lock()
	if a.confirmPending == nil {
		a.confirmPending = map[string]chan ConfirmResolution{}
	}
	a.confirmSeq++
	prompt.ID = fmt.Sprintf("confirm-%d", a.confirmSeq)
	a.confirmPending[prompt.ID] = ch
	a.confirmMu.Unlock()

	dismissed := false
	clearPrompt := func(reason string) {
		a.confirmMu.Lock()
		delete(a.confirmPending, prompt.ID)
		a.confirmMu.Unlock()
		if dismissed {
			return
		}
		dismissed = true
		if dismiss != nil {
			dismiss(prompt.ID, reason)
		} else if emit == nil {
			a.emit("reims:confirm-resolved", ConfirmResolvedEvent{ID: prompt.ID, Reason: reason})
		}
	}
	defer clearPrompt("canceled")

	if emit != nil {
		emit(prompt)
	} else {
		a.showMainWindow()
		a.emit("reims:confirm-request", prompt)
	}

	timer := time.NewTimer(confirmPromptTimeout)
	defer timer.Stop()
	select {
	case res, open := <-ch:
		if !open {
			clearPrompt("canceled")
			return ConfirmResolution{Approved: false, Reason: "canceled"}, nil
		}
		reason := res.Reason
		if reason == "" {
			if res.Approved {
				reason = "approved"
			} else {
				reason = "denied"
			}
		}
		clearPrompt(reason)
		return res, nil
	case <-ctx.Done():
		clearPrompt("canceled")
		return ConfirmResolution{Approved: false, Reason: "canceled"}, ctx.Err()
	case <-timer.C:
		clearPrompt("timeout")
		if broker != nil {
			broker.Audit(pluginID, "CONFIRM_TIMEOUT", prompt.Kind)
		}
		return ConfirmResolution{Approved: false, Reason: "timeout"}, nil
	}
}

// ResolveConfirmRequest delivers the user's answer to a pending host confirmation dialog.
func (a *App) ResolveConfirmRequest(id string, approved bool, durationMinutes int, untilPhaseExit bool) error {
	if approved && !untilPhaseExit && durationMinutes <= 0 {
		durationMinutes = 30
	}
	a.confirmMu.Lock()
	ch, ok := a.confirmPending[id]
	if !ok {
		a.confirmMu.Unlock()
		return errors.New("confirmation request has expired or was already resolved")
	}
	delete(a.confirmPending, id)
	select {
	case ch <- ConfirmResolution{
		Approved:        approved,
		DurationMinutes: durationMinutes,
		UntilPhaseExit:  untilPhaseExit,
	}:
	default:
	}
	a.confirmMu.Unlock()
	return nil
}

func (a *App) cancelPendingConfirmations() {
	a.confirmMu.Lock()
	pending := a.confirmPending
	a.confirmPending = nil
	a.protectedPhaseGrants = nil
	a.protectedPhaseInFlight = nil
	a.confirmMu.Unlock()
	a.mu.Lock()
	emit := a.confirmEmit
	dismiss := a.confirmDismiss
	a.mu.Unlock()
	for id, ch := range pending {
		close(ch)
		if dismiss != nil {
			dismiss(id, "canceled")
		} else if emit == nil {
			a.emit("reims:confirm-resolved", ConfirmResolvedEvent{ID: id, Reason: "canceled"})
		}
	}
}

func normalizeGrantDuration(minutes int) time.Duration {
	switch minutes {
	case 10, 30, 60:
		return time.Duration(minutes) * time.Minute
	default:
		if minutes <= 0 {
			return 30 * time.Minute
		}
		if minutes > 120 {
			return 120 * time.Minute
		}
		return time.Duration(minutes) * time.Minute
	}
}

func (a *App) recordProtectedPhaseGrant(broker *plugin.Broker, pluginID, vmKey, phase string, durationMinutes int, untilPhaseExit bool) {
	now := time.Now()
	grant := protectedPhaseGrant{
		pluginID:       pluginID,
		vmKey:          vmKey,
		phase:          phase,
		grantedAt:      now,
		untilPhaseExit: untilPhaseExit,
	}
	if !untilPhaseExit {
		grant.expiresAt = now.Add(normalizeGrantDuration(durationMinutes))
	}
	a.confirmMu.Lock()
	if a.protectedPhaseGrants == nil {
		a.protectedPhaseGrants = map[phaseGrantKey]protectedPhaseGrant{}
	}
	a.protectedPhaseGrants[phaseGrantKey{pluginID: pluginID, vmKey: vmKey}] = grant
	a.confirmMu.Unlock()
	if broker != nil {
		scope := fmt.Sprintf("%s:%dm", phase, durationMinutes)
		if untilPhaseExit {
			scope = phase + ":until_phase_exit"
		}
		broker.Audit(pluginID, "PHASE_AUTH_GRANTED", vmKey+" "+scope)
	}
	a.refreshAgentSessionVisuals(vmKey)
}

func (a *App) recordProtectedPhaseDenial(mgr *plugin.Manager, broker *plugin.Broker, pluginID, vmKey, vmName, phase string) {
	now := time.Now()
	a.confirmMu.Lock()
	if a.protectedPhaseGrants == nil {
		a.protectedPhaseGrants = map[phaseGrantKey]protectedPhaseGrant{}
	}
	a.protectedPhaseGrants[phaseGrantKey{pluginID: pluginID, vmKey: vmKey}] = protectedPhaseGrant{
		pluginID:  pluginID,
		vmKey:     vmKey,
		phase:     phase,
		grantedAt: now,
		expiresAt: now.Add(protectedPhaseDenialCooldown),
		denied:    true,
	}
	a.confirmMu.Unlock()
	if broker != nil {
		broker.Audit(pluginID, "PHASE_AUTH_DENIED", vmKey+" "+phase)
	}
	a.handlePluginPermissionDeniedForVM(mgr, pluginID, vmKey, vmName, "confirmation_denied")
}

// grantProtectedPhase records an in-memory #105 authorization directly from a
// host-owned confirmation UI (for example the auto-install preflight flow).
func (a *App) grantProtectedPhase(pluginID, vmKey, phase string, durationMinutes int, untilPhaseExit bool) {
	var broker *plugin.Broker
	a.mu.Lock()
	if a.pluginMgr != nil {
		broker = a.pluginMgr.Broker()
	}
	a.mu.Unlock()
	if phase == "" {
		phase = driver.PhaseInstaller
	}
	a.recordProtectedPhaseGrant(broker, pluginID, vmKey, phase, durationMinutes, untilPhaseExit)
}

func (a *App) lookupProtectedPhaseGrant(pluginID, vmKey string) (protectedPhaseGrant, bool) {
	now := time.Now()
	key := phaseGrantKey{pluginID: pluginID, vmKey: vmKey}
	a.confirmMu.Lock()
	defer a.confirmMu.Unlock()
	g, ok := a.protectedPhaseGrants[key]
	if !ok {
		return protectedPhaseGrant{}, false
	}
	if g.denied && !g.isDeniedActive(now) {
		delete(a.protectedPhaseGrants, key)
		return protectedPhaseGrant{}, false
	}
	if !g.denied && !g.isActive(now) {
		delete(a.protectedPhaseGrants, key)
		return protectedPhaseGrant{pluginID: pluginID, vmKey: vmKey, phase: g.phase, expiresAt: g.expiresAt}, false
	}
	return g, true
}

func (a *App) revokeProtectedPhaseForPluginVM(pluginID, vmKey, reason string) {
	a.confirmMu.Lock()
	var revoked []protectedPhaseGrant
	for k, g := range a.protectedPhaseGrants {
		if k.vmKey == vmKey && (pluginID == "" || k.pluginID == pluginID) {
			revoked = append(revoked, g)
			delete(a.protectedPhaseGrants, k)
		}
	}
	for k := range a.protectedPhaseInFlight {
		if k.vmKey == vmKey && (pluginID == "" || k.pluginID == pluginID) {
			delete(a.protectedPhaseInFlight, k)
		}
	}
	a.confirmMu.Unlock()
	var broker *plugin.Broker
	a.mu.Lock()
	if a.pluginMgr != nil {
		broker = a.pluginMgr.Broker()
	}
	a.mu.Unlock()
	if broker != nil {
		for _, g := range revoked {
			if !g.denied {
				broker.Audit(g.pluginID, "PHASE_AUTH_REVOKED", vmKey+" "+reason)
			}
		}
	}
}

func (a *App) revokeApprovedProtectedPhaseForPluginVM(pluginID, vmKey, reason string) {
	a.confirmMu.Lock()
	var revoked []protectedPhaseGrant
	for k, g := range a.protectedPhaseGrants {
		if k.vmKey == vmKey && (pluginID == "" || k.pluginID == pluginID) && !g.denied {
			revoked = append(revoked, g)
			delete(a.protectedPhaseGrants, k)
		}
	}
	a.confirmMu.Unlock()
	var broker *plugin.Broker
	a.mu.Lock()
	if a.pluginMgr != nil {
		broker = a.pluginMgr.Broker()
	}
	a.mu.Unlock()
	if broker != nil {
		for _, g := range revoked {
			broker.Audit(g.pluginID, "PHASE_AUTH_REVOKED", vmKey+" "+reason)
		}
	}
}

func (a *App) revokeProtectedPhaseForVM(vmKey, reason string) {
	a.confirmMu.Lock()
	var revoked []protectedPhaseGrant
	for k, g := range a.protectedPhaseGrants {
		if k.vmKey == vmKey {
			revoked = append(revoked, g)
			delete(a.protectedPhaseGrants, k)
		}
	}
	for k := range a.protectedPhaseInFlight {
		if k.vmKey == vmKey {
			delete(a.protectedPhaseInFlight, k)
		}
	}
	a.confirmMu.Unlock()
	var broker *plugin.Broker
	a.mu.Lock()
	if a.pluginMgr != nil {
		broker = a.pluginMgr.Broker()
	}
	a.mu.Unlock()
	if broker != nil {
		for _, g := range revoked {
			if !g.denied {
				broker.Audit(g.pluginID, "PHASE_AUTH_REVOKED", vmKey+" "+reason)
			}
		}
	}
}

func (a *App) buildProtectedPhasePrompt(pluginID string, vm driver.VMInfo, phase string, preferUntilExit bool) ConfirmPrompt {
	loc := a.computerUseLocale()
	phaseLabel := i18n.M(loc, "err.computer_use.phase."+phase, nil)
	return ConfirmPrompt{
		Kind:                 "protected_phase",
		PluginID:             pluginID,
		VM:                   vm.Ref().Key(),
		VMName:               vm.Name,
		Phase:                phase,
		Title:                i18n.M(loc, "confirm.phase.title", i18n.Vars{"phase": phaseLabel}),
		Message:              i18n.M(loc, "confirm.phase.message", i18n.Vars{"name": vm.Name, "phase": phaseLabel}),
		ConfirmLabel:         i18n.T(loc, "confirm.phase.allow"),
		CancelLabel:          i18n.T(loc, "confirm.phase.deny"),
		Danger:               true,
		AllowDurationChoice:  true,
		DefaultDurationMin:   30,
		PreferUntilPhaseExit: preferUntilExit,
	}
}

// authorizeProtectedPhase enforces #105 for `installer` and `recovery` phases.
// When blocking is false (ordinary host/console.* calls), an unauthorized call
// triggers a native confirmation dialog asynchronously and returns
// `confirmation_required` immediately. When blocking is true (explicit
// host/session.begin requesting protected-phase auth), it waits for the user's
// decision and returns nil or `confirmation_denied`.
func (a *App) authorizeProtectedPhase(ctx context.Context, mgr *plugin.Manager, pluginID string, vm driver.VMInfo, phase string, blocking, preferUntilExit bool) error {
	if phase != driver.PhaseInstaller && phase != driver.PhaseRecovery {
		return nil
	}
	vmKeyStr := vm.Ref().Key()
	var broker *plugin.Broker
	var reg *plugin.Registry
	if mgr != nil {
		broker = mgr.Broker()
		reg = mgr.Registry()
	}

	now := time.Now()
	key := phaseGrantKey{pluginID: pluginID, vmKey: vmKeyStr}
	a.confirmMu.Lock()
	g, exists := a.protectedPhaseGrants[key]
	if exists && g.denied && !g.isDeniedActive(now) {
		delete(a.protectedPhaseGrants, key)
		exists = false
	} else if exists && !g.denied && !g.isActive(now) {
		delete(a.protectedPhaseGrants, key)
		exists = false
		if broker != nil {
			broker.Audit(pluginID, "PHASE_AUTH_EXPIRED", vmKeyStr+" "+g.phase)
		}
	}
	a.confirmMu.Unlock()

	if exists && g.isActive(now) && g.phase == phase {
		return nil
	}
	if exists && g.denied && !blocking {
		if a.hasActiveAgentSessionOwnedBy(vmKeyStr, pluginID) {
			a.handlePluginPermissionDeniedForVM(mgr, pluginID, vmKeyStr, vm.Name, "confirmation_denied")
		}
		return a.computerUseHostError("confirmation_denied", "err.computer_use.phase_denied", i18n.Vars{"name": vm.Name})
	}

	prompt := a.buildProtectedPhasePrompt(pluginID, vm, phase, preferUntilExit)
	if blocking {
		res, err := a.requestHostConfirm(ctx, broker, reg, pluginID, prompt)
		if err != nil {
			a.handlePluginPermissionDeniedForVM(mgr, pluginID, vmKeyStr, vm.Name, "confirmation_denied")
			return err
		}
		if res.Approved {
			a.recordProtectedPhaseGrant(broker, pluginID, vmKeyStr, phase, res.DurationMinutes, res.UntilPhaseExit)
			return nil
		}
		a.recordProtectedPhaseDenial(mgr, broker, pluginID, vmKeyStr, vm.Name, phase)
		return a.computerUseHostError("confirmation_denied", "err.computer_use.phase_denied", i18n.Vars{"name": vm.Name})
	}

	// Non-blocking path: trigger at most one in-flight confirmation dialog per (plugin, VM).
	a.confirmMu.Lock()
	if a.protectedPhaseInFlight == nil {
		a.protectedPhaseInFlight = map[phaseGrantKey]bool{}
	}
	alreadyInFlight := a.protectedPhaseInFlight[key]
	if !alreadyInFlight {
		a.protectedPhaseInFlight[key] = true
	}
	a.confirmMu.Unlock()

	if !alreadyInFlight {
		go func() {
			defer func() {
				a.confirmMu.Lock()
				delete(a.protectedPhaseInFlight, key)
				a.confirmMu.Unlock()
			}()
			res, err := a.requestHostConfirm(context.Background(), broker, reg, pluginID, prompt)
			if err != nil {
				a.handlePluginPermissionDeniedForVM(mgr, pluginID, vmKeyStr, vm.Name, "confirmation_denied")
				return
			}
			if res.Approved {
				a.recordProtectedPhaseGrant(broker, pluginID, vmKeyStr, phase, res.DurationMinutes, res.UntilPhaseExit)
			} else {
				a.recordProtectedPhaseDenial(mgr, broker, pluginID, vmKeyStr, vm.Name, phase)
			}
		}()
	}

	phaseLabel := i18n.M(a.computerUseLocale(), "err.computer_use.phase."+phase, nil)
	return a.computerUseHostError("confirmation_required", "err.computer_use.phase_confirmation", i18n.Vars{"name": vm.Name, "phase": phaseLabel})
}

// trackVMPhaseTransitions compares current VM phases against the last observed
// values, broadcasts `vm/phaseChanged` to running Sidecars, and revokes
// protected-phase authorizations whenever a VM leaves installer/recovery or stops.
func (a *App) trackVMPhaseTransitions(vms []driver.VMListItem) {
	a.mu.Lock()
	var startingVMs map[string]bool
	if len(a.transitions) > 0 {
		startingVMs = make(map[string]bool, len(a.transitions))
		for k, tr := range a.transitions {
			if tr == "starting" || tr == "resuming" {
				startingVMs[k] = true
			}
		}
	}
	a.mu.Unlock()

	a.confirmMu.Lock()
	if a.lastVMPhases == nil {
		a.lastVMPhases = map[string]string{}
	}
	type transition struct {
		vmKey, driverID, name, from, to string
		stopped                         bool
	}
	var changes []transition
	seen := map[string]bool{}
	for _, vm := range vms {
		key := vmKeyForDriver(vm.DriverID, vm.Name)
		seen[key] = true
		phase := strings.TrimSpace(vm.Phase)
		if phase == "" {
			phase = driver.PhaseNormal
		}
		prev, hadPrev := a.lastVMPhases[key]
		if !hadPrev {
			a.lastVMPhases[key] = phase
			continue
		}
		if prev != phase {
			a.lastVMPhases[key] = phase
			changes = append(changes, transition{
				vmKey: key, driverID: vm.DriverID, name: vm.Name,
				from: prev, to: phase, stopped: vm.State != "running" && !startingVMs[key],
			})
		} else if vm.State == "stopped" || vm.State == "suspended" || vm.State == "broken" {
			// Skip revoking grants while a VM is actively transitioning into start/resume
			// (e.g. StartAutoInstall launching a stopped VM), otherwise ensure stopped VMs
			// never keep stale in-memory phase grants alive.
			if !(vm.State == "stopped" && startingVMs[key]) && a.hasProtectedPhaseGrantLocked(key) {
				changes = append(changes, transition{
					vmKey: key, driverID: vm.DriverID, name: vm.Name,
					from: prev, to: phase, stopped: true,
				})
			}
		}
	}
	var vanished []string
	for key := range a.lastVMPhases {
		if !seen[key] {
			delete(a.lastVMPhases, key)
			if a.hasProtectedPhaseGrantLocked(key) {
				vanished = append(vanished, key)
			}
		}
	}
	a.confirmMu.Unlock()

	for _, key := range vanished {
		a.revokeProtectedPhaseForVM(key, "vm_removed")
	}

	a.mu.Lock()
	mgr := a.pluginMgr
	a.mu.Unlock()

	for _, ch := range changes {
		if ch.stopped {
			a.revokeProtectedPhaseForVM(ch.vmKey, "vm_stopped")
		} else if (ch.from == driver.PhaseInstaller || ch.from == driver.PhaseRecovery) && ch.to != ch.from {
			a.revokeProtectedPhaseForVM(ch.vmKey, "left_protected_phase")
		}
		if ch.from != ch.to && mgr != nil {
			mgr.NotifyRunningSidecars("vm/phaseChanged", map[string]any{
				"vm":        ch.vmKey,
				"driver_id": ch.driverID,
				"name":      ch.name,
				"from":      ch.from,
				"to":        ch.to,
			})
		}
	}
}

func (a *App) hasProtectedPhaseGrantLocked(vmKey string) bool {
	for k, g := range a.protectedPhaseGrants {
		if k.vmKey == vmKey && !g.denied {
			return true
		}
	}
	return false
}

// revokeProtectedPhaseForInactivePlugins removes any in-memory protected-phase
// grants held by plugins that are no longer active, even if they never opened
// an Agent session (e.g. read-only screenshot or host/ui.confirm grants).
func (a *App) revokeProtectedPhaseForInactivePlugins(reg *plugin.Registry, broker *plugin.Broker, reason string) {
	if reg == nil {
		return
	}
	var revoked []phaseGrantKey
	a.confirmMu.Lock()
	for k := range a.protectedPhaseGrants {
		if !reg.IsActive(k.pluginID) {
			delete(a.protectedPhaseGrants, k)
			revoked = append(revoked, k)
		}
	}
	a.confirmMu.Unlock()
	if broker != nil {
		for _, k := range revoked {
			broker.Audit(k.pluginID, "PHASE_AUTH_REVOKED", k.vmKey+" "+reason)
		}
	}
}
