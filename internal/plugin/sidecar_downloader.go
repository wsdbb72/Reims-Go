package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Nwflower/reims-go/internal/downloader"
)

const (
	downloaderProgressMinInterval = 50 * time.Millisecond
	downloaderProgressMaxMessage  = 256
	downloaderProgressMaxIDLen    = 64
)

type downloaderProgressEntry struct {
	mu       sync.Mutex
	closed   bool
	doneSent bool
	lastEmit time.Time
	cb       func(downloader.Progress)
}

// downloaderProgressHub routes `host/downloader.progress` callbacks emitted by
// an active L3 downloader sidecar process back to the matching in-flight
// Download call. Updates are field-bounded, rate-throttled, and serialized
// against unregistration so late frames after completion or cancellation never
// invoke callbacks.
type downloaderProgressHub struct {
	mu          sync.RWMutex
	seq         atomic.Uint64
	cbs         map[string]*downloaderProgressEntry
	minInterval time.Duration
	now         func() time.Time
}

func newDownloaderProgressHub() *downloaderProgressHub {
	return &downloaderProgressHub{
		cbs:         make(map[string]*downloaderProgressEntry),
		minInterval: downloaderProgressMinInterval,
		now:         time.Now,
	}
}

func (h *downloaderProgressHub) register(cb func(downloader.Progress)) (string, func()) {
	id := fmt.Sprintf("dl-%d", h.seq.Add(1))
	var entry *downloaderProgressEntry
	if cb != nil {
		entry = &downloaderProgressEntry{cb: cb}
		h.mu.Lock()
		h.cbs[id] = entry
		h.mu.Unlock()
	}
	return id, func() {
		h.mu.Lock()
		delete(h.cbs, id)
		h.mu.Unlock()
		if entry != nil {
			entry.mu.Lock()
			entry.closed = true
			entry.cb = nil
			entry.mu.Unlock()
		}
	}
}

func clampProgressMessage(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) <= downloaderProgressMaxMessage {
		return s
	}
	cut := downloaderProgressMaxMessage
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func (h *downloaderProgressHub) handleRPC(_ context.Context, raw json.RawMessage) (any, error) {
	var msg struct {
		DownloadID  string  `json:"download_id"`
		Done        int64   `json:"done"`
		Total       int64   `json:"total"`
		SpeedBPS    float64 `json:"speed_bps"`
		Connections int     `json:"connections"`
		Message     string  `json:"message"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil, err
	}
	if msg.DownloadID == "" || len(msg.DownloadID) > downloaderProgressMaxIDLen {
		return map[string]any{"ok": true}, nil
	}
	h.mu.RLock()
	entry := h.cbs[msg.DownloadID]
	h.mu.RUnlock()
	if entry == nil {
		return map[string]any{"ok": true}, nil
	}
	if msg.Done < 0 {
		msg.Done = 0
	}
	if msg.Total < 0 {
		msg.Total = 0
	}
	if msg.SpeedBPS < 0 {
		msg.SpeedBPS = 0
	}
	if msg.Connections < 0 {
		msg.Connections = 0
	}
	progress := downloader.Progress{
		Done:        msg.Done,
		Total:       msg.Total,
		SpeedBPS:    msg.SpeedBPS,
		Connections: msg.Connections,
		Message:     clampProgressMessage(msg.Message),
	}
	now := h.now()
	entry.mu.Lock()
	if entry.closed || entry.doneSent || entry.cb == nil {
		entry.mu.Unlock()
		return map[string]any{"ok": true}, nil
	}
	isFinal := progress.Total > 0 && progress.Done >= progress.Total
	if !entry.lastEmit.IsZero() && !isFinal && h.minInterval > 0 && now.Sub(entry.lastEmit) < h.minInterval {
		entry.mu.Unlock()
		return map[string]any{"ok": true}, nil
	}
	entry.lastEmit = now
	if isFinal {
		entry.doneSent = true
	}
	entry.cb(progress)
	entry.mu.Unlock()
	return map[string]any{"ok": true}, nil
}

type sidecarDownloader struct {
	contrib    DownloaderContribution
	sup        *SidecarSupervisor
	hub        *downloaderProgressHub
	settingsFn func() (map[string]any, error)
}

func newSidecarDownloader(contrib DownloaderContribution, sup *SidecarSupervisor, hub *downloaderProgressHub, settingsFn func() (map[string]any, error)) downloader.Provider {
	return &sidecarDownloader{contrib: contrib, sup: sup, hub: hub, settingsFn: settingsFn}
}

func (s *sidecarDownloader) ID() string {
	return s.contrib.ID
}

func (s *sidecarDownloader) Download(ctx context.Context, req downloader.Request, onProgress func(downloader.Progress)) error {
	dlID, unregister := s.hub.register(onProgress)
	defer unregister()

	var settings map[string]any
	if s.settingsFn != nil {
		var err error
		settings, err = s.settingsFn()
		if err != nil {
			return fmt.Errorf("load downloader settings: %w", err)
		}
	}
	var resp struct {
		OK bool `json:"ok"`
	}
	return s.sup.Call(ctx, "downloader/download", map[string]any{
		"downloader_id": s.contrib.ID,
		"download_id":   dlID,
		"request":       req,
		"settings":      settings,
	}, &resp)
}
