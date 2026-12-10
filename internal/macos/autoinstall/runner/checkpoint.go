package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/pkg/atomicfile"
)

var checkpointMu sync.Mutex

// Checkpoint stores non-sensitive run progress so auto-install can resume
// cleanly across restarts or paused_for_user interventions.
// Passwords and raw screenshots are NEVER persisted.
type Checkpoint struct {
	Version                 int       `json:"version"`
	VM                      string    `json:"vm"`
	Stage                   string    `json:"stage"`
	Status                  string    `json:"status"`
	Message                 string    `json:"message,omitempty"`
	PauseReason             string    `json:"pause_reason,omitempty"`
	UnknownPageSummary      string    `json:"unknown_page_summary,omitempty"`
	MatchedRules            []string  `json:"matched_rules,omitempty"`
	FinishInstallDone       bool      `json:"finish_install_done,omitempty"`
	ProvisionFallbackNeeded bool      `json:"provision_fallback_needed,omitempty"`
	Config                  RunConfig `json:"config"`
	StartedAt               time.Time `json:"started_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

func cloneCheckpoint(cp Checkpoint) Checkpoint {
	cp.MatchedRules = append([]string(nil), cp.MatchedRules...)
	return cp
}

// checkpointPath derives a collision-free, traversal-proof filename inside
// <dataDir>/runs/ using a sanitized ASCII prefix plus the first 64 bits of the
// VM key's SHA-256 digest. This prevents path traversal ("..", separators),
// Windows reserved device names ("CON", "NUL"), case-folding collisions, and
// separator-replacement collisions ("a/b" vs "a_b").
func checkpointPath(dataDir, vmKey string) string {
	trimmed := strings.TrimSpace(vmKey)
	sum := sha256.Sum256([]byte(trimmed))
	digest := hex.EncodeToString(sum[:8])

	var slug strings.Builder
	for _, r := range trimmed {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			slug.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			slug.WriteRune(r - 'A' + 'a')
		case r == '-' || r == '_':
			slug.WriteRune(r)
		default:
			if slug.Len() > 0 {
				slug.WriteByte('_')
			}
		}
		if slug.Len() >= 32 {
			break
		}
	}
	prefix := strings.Trim(slug.String(), "_-")
	if prefix == "" {
		prefix = "vm"
	}
	return filepath.Join(dataDir, "runs", prefix+"-"+digest+".json")
}

func saveCheckpoint(dataDir string, cp Checkpoint) error {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	return saveCheckpointLocked(dataDir, cp)
}

func saveCheckpointLocked(dataDir string, cp Checkpoint) error {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(cp.VM) == "" {
		return nil
	}
	cp.Version = 1
	cp.UpdatedAt = time.Now().UTC()
	path := checkpointPath(dataDir, cp.VM)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return atomicfile.WriteJSON(path, cp, 0o600)
}

// LoadCheckpoint loads an existing run checkpoint for vmKey if present.
func LoadCheckpoint(dataDir, vmKey string) (Checkpoint, bool) {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	return loadCheckpointLocked(dataDir, vmKey)
}

func loadCheckpointLocked(dataDir, vmKey string) (Checkpoint, bool) {
	trimmed := strings.TrimSpace(vmKey)
	if strings.TrimSpace(dataDir) == "" || trimmed == "" {
		return Checkpoint{}, false
	}
	raw, err := os.ReadFile(checkpointPath(dataDir, trimmed))
	if err != nil {
		return Checkpoint{}, false
	}
	var cp Checkpoint
	if err := json.Unmarshal(raw, &cp); err != nil || strings.TrimSpace(cp.VM) != trimmed {
		return Checkpoint{}, false
	}
	return cp, true
}

// ListCheckpoints returns all valid persisted run checkpoints in <dataDir>/runs/.
func ListCheckpoints(dataDir string) []Checkpoint {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, "runs"))
	if err != nil {
		return nil
	}
	out := make([]Checkpoint, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dataDir, "runs", entry.Name()))
		if err != nil {
			continue
		}
		var cp Checkpoint
		if err := json.Unmarshal(raw, &cp); err != nil || strings.TrimSpace(cp.VM) == "" {
			continue
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VM < out[j].VM })
	return out
}

// MarkCheckpointStopped transitions a persisted running/paused checkpoint on
// disk to StatusStopped so a restarted host never gets stuck reporting a
// dead run as active.
func MarkCheckpointStopped(dataDir, vmKey, message string) error {
	if strings.TrimSpace(message) == "" {
		message = "Stopped by user"
	}
	return MarkCheckpointOutcome(dataDir, vmKey, StatusStopped, "", message)
}

// MarkCheckpointOutcome transitions an active (running/paused) checkpoint on
// disk to a terminal status with a pause reason and user-visible message.
func MarkCheckpointOutcome(dataDir, vmKey, status, pauseReason, message string) error {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	cp, ok := loadCheckpointLocked(dataDir, vmKey)
	if !ok {
		return nil
	}
	if cp.Status != StatusRunning && cp.Status != StatusPausedForUser {
		return nil
	}
	cp.Status = status
	cp.PauseReason = strings.TrimSpace(pauseReason)
	if strings.TrimSpace(message) != "" {
		cp.Message = strings.TrimSpace(message)
	}
	return saveCheckpointLocked(dataDir, cp)
}

var (
	reDiagEmail   = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b`)
	reDiagUUID    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reDiagMAC     = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b`)
	reDiagIPv4    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reDiagWinHome = regexp.MustCompile(`(?i)[a-z]:\\users\\[^\s"'<>|]+`)
	reDiagMacHome = regexp.MustCompile(`/Users/[^\s"'<>|:;]+`)
	reDiagHexTok  = regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`)
)

// RedactDiagnosticText removes user names, hardware identifiers, emails, IPs,
// home paths, UUIDs, MACs, and long tokens before persisting or exposing an
// unknown-page text summary for copying or bug reports.
func RedactDiagnosticText(raw string, cfg RunConfig) string {
	out := host.RedactText(strings.TrimSpace(raw))
	// Scrub structured PII/identifiers BEFORE substituting FullName/AccountName
	// so "<user>" angle brackets cannot break email or home-path patterns.
	out = reDiagEmail.ReplaceAllString(out, "<email>")
	out = reDiagWinHome.ReplaceAllString(out, "<path>")
	out = reDiagMacHome.ReplaceAllString(out, "<path>")
	out = reDiagUUID.ReplaceAllString(out, "<uuid>")
	out = reDiagMAC.ReplaceAllString(out, "<mac>")
	out = reDiagIPv4.ReplaceAllString(out, "<ip>")
	out = reDiagHexTok.ReplaceAllString(out, "<token>")
	for _, secret := range []string{cfg.FullName, cfg.AccountName} {
		s := strings.TrimSpace(secret)
		runeLen := utf8.RuneCountInString(s)
		if runeLen >= 4 || (runeLen >= 2 && !isPureASCIIName(s)) {
			out = replaceCaseInsensitive(out, s, "<user>")
		} else if runeLen >= 2 {
			out = replaceCaseInsensitiveWholeWord(out, s, "<user>")
		}
	}
	return truncateUTF8(out, 1200)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func replaceCaseInsensitive(s, old, repl string) string {
	if old == "" {
		return s
	}
	re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(old))
	if err != nil {
		return strings.ReplaceAll(s, old, repl)
	}
	return re.ReplaceAllLiteralString(s, repl)
}

func isPureASCIIName(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func isDiagWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

func replaceCaseInsensitiveWholeWord(s, old, repl string) string {
	if old == "" {
		return s
	}
	re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(old))
	if err != nil {
		return s
	}
	locs := re.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if start > 0 {
			prev, _ := utf8.DecodeLastRuneInString(s[:start])
			if isDiagWordRune(prev) {
				continue
			}
		}
		if end < len(s) {
			next, _ := utf8.DecodeRuneInString(s[end:])
			if isDiagWordRune(next) {
				continue
			}
		}
		b.WriteString(s[last:start])
		b.WriteString(repl)
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}
