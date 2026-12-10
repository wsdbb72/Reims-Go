package installguide

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/Nwflower/reims-go/internal/config"
	"github.com/Nwflower/reims-go/pkg/atomicfile"
)

const progressFile = ".reims-go-install-guide.json"

type checkpoint struct {
	Name        string `json:"name"`
	Kind        Kind   `json:"kind"`
	Media       string `json:"media,omitempty"`
	Step        page   `json:"step"`
	RestartFrom uint32 `json:"restart_from,omitempty"`
}

func (p page) postInstall() bool {
	switch p {
	case setup, network, account, localUser, preferences, desktop, restored, toolsTerminal, toolsVerify:
		return true
	}
	return false
}

func (p page) recoveryStep(k Kind) bool {
	switch p {
	case boot, waitInstall:
		return true
	case terminal, command, verifyCommand:
		return k == Offline
	case selectDisk, formatDisk:
		return k == Online
	case reinstall:
		return k != Offline
	case recoverMenu, mediaChoice:
		return k == BuiltIn
	}
	return false
}

// PostInstallStep identifies a post-install manual guide step that can be
// seeded when recovery exits outside the manual guide (for example through an
// auto-install plugin).
type PostInstallStep string

const (
	StepSetup    PostInstallStep = PostInstallStep(setup)
	StepDesktop  PostInstallStep = PostInstallStep(desktop)
	StepRestored PostInstallStep = PostInstallStep(restored)
)

func loadCheckpoint(dir, name string) (checkpoint, bool) {
	if dir == "" || name == "" {
		return checkpoint{}, false
	}
	raw, err := os.ReadFile(filepath.Join(dir, progressFile))
	var cp checkpoint
	if err != nil || json.Unmarshal(raw, &cp) != nil || cp.Name != name {
		return checkpoint{}, false
	}
	return cp, true
}

// HasPostInstallCheckpoint reports whether dir holds a valid post-install
// manual guide checkpoint for name.
func HasPostInstallCheckpoint(dir, name string) bool {
	cp, ok := loadCheckpoint(dir, name)
	return ok && cp.Step.postInstall()
}

// SavePostInstallHandoff writes a post-install guide checkpoint into dir so
// the original manual installation guide resumes at step (or restartPending if
// restartFrom matches the running boot PID) after recovery exits.
func SavePostInstallHandoff(dir, name string, kind Kind, media string, step PostInstallStep, restartFrom uint32) error {
	if dir == "" || name == "" {
		return nil
	}
	p := page(step)
	if !p.postInstall() {
		return nil
	}
	g := Guide{
		Name:  name,
		Kind:  kind,
		dir:   dir,
		media: media,
	}
	return g.save(p, restartFrom)
}

// AdvancePostInstallHandoff ensures dir holds a post-install guide checkpoint
// at least as far as step without downgrading an active desktop or Guest Tools
// step or losing a pending restartFrom guard.
func AdvancePostInstallHandoff(dir, name string, fallbackKind Kind, step PostInstallStep) error {
	if dir == "" || name == "" {
		return nil
	}
	target := page(step)
	if !target.postInstall() {
		return nil
	}
	kind := fallbackKind
	media := ""
	if cp, ok := loadCheckpoint(dir, name); ok {
		kind = cp.Kind
		media = cp.Media
		if cp.Step.postInstall() {
			// Never regress Guest Tools or an already-reached desktop step.
			if cp.Step == toolsTerminal || cp.Step == toolsVerify {
				return nil
			}
			if target != desktop {
				// Already at a post-install step (e.g. setup/restored/desktop); keep
				// existing step and any pending RestartFrom untouched.
				return nil
			}
			if cp.Step == desktop {
				// Already at desktop; keep any pending RestartFrom guard intact.
				return nil
			}
		}
	}
	g := Guide{
		Name:  name,
		Kind:  kind,
		dir:   dir,
		media: media,
	}
	return g.save(target, 0)
}

// Resume attaches ordinary boots only when this VM has a pending post-install
// walkthrough. A restart request never replays an operation on startup.
func (g *Guide) Resume(dir, media string, recovery bool) bool {
	g.dir, g.media, g.initial = dir, media, boot
	if dir == "" {
		return recovery
	}
	cp, ok := loadCheckpoint(dir, g.Name)
	if !ok {
		return recovery
	}
	if recovery {
		// Older checkpoints may contain the abbreviated installer path from show.
		sameMedia := strings.EqualFold(config.ExpandHomePath(cp.Media), media)
		if cp.Kind == g.Kind && sameMedia && cp.Step.recoveryStep(g.Kind) {
			g.initial = cp.Step
		}
		return true
	}
	if !cp.Step.postInstall() {
		return false
	}
	g.Kind, g.initial = cp.Kind, cp.Step
	if cp.RestartFrom != 0 && cp.RestartFrom == g.PID {
		g.initial = restartPending
	} else if g.initial == toolsTerminal && !g.ToolsAttached {
		g.initial = desktop
	}
	return true
}

func (g Guide) save(step page, restartFrom uint32) error {
	if g.dir == "" {
		return errors.New("missing VM directory for installation progress")
	}
	path := filepath.Join(g.dir, progressFile)
	if step == done {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	b, err := json.Marshal(checkpoint{g.Name, g.Kind, g.media, step, restartFrom})
	if err != nil {
		return err
	}
	return atomicfile.Write(path, b, 0o600)
}
