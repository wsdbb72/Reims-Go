package archtest

import (
	"strings"
	"testing"
)

// packageTier assigns every repository package to a downward-only architectural
// tier so lower layers cannot silently pull in orchestration or entrypoint code.
//
//	0: pkg/*              (public zero-domain-dep contracts & primitives)
//	1: leaf internal/*    (config, host, netproxy, fetch, qmp, control, etc.)
//	2: domain internal/*  (driver, runtime, plugin, guesttools, lifecycle, macos)
//	3: internal/service/* (shared GUI/CLI/control application services)
//	4: entrypoints        (main, internal/cli, internal/app)
func packageTier(dir string) int {
	switch {
	case dir == "pkg" || strings.HasPrefix(dir, "pkg/"):
		return 0
	case dir == "." || dir == "internal/app" || dir == "internal/cli":
		return 4
	case dir == "internal/service" || strings.HasPrefix(dir, "internal/service/"):
		return 3
	case dir == "internal/driver" ||
		dir == "internal/runtime" ||
		dir == "internal/plugin" || strings.HasPrefix(dir, "internal/plugin/") ||
		dir == "internal/guesttools" ||
		dir == "internal/appwindow" ||
		dir == "internal/lifecycle" ||
		dir == "internal/datamigrate" ||
		dir == "internal/dataroot" ||
		isMacOSDir(dir):
		return 2
	default:
		return 1
	}
}

// legacyCrossTierEdges records exact pre-existing production import edges that
// cross a stricter boundary (shrink-only ratchet).
var legacyCrossTierEdges = map[string]string{
	"internal/runtime->internal/plugin": "runtime manifest/kind metadata still references plugin helpers; decouple in Batch 4",
}

func TestPackageLayeringDAG(t *testing.T) {
	seenLegacy := map[string]bool{}
	for _, s := range sources(t) {
		if s.isTest() || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		fromDir := s.dir()
		if strings.HasPrefix(fromDir, "internal/testutil") {
			continue
		}
		fromTier := packageTier(fromDir)
		for _, toDir := range s.imports() {
			// Production code may never import internal/testutil.
			if strings.HasPrefix(toDir, "internal/testutil") {
				t.Errorf("%s imports test-only package %s", s.rel, toDir)
				continue
			}
			// CLI must stay independent of the Wails desktop composition package.
			if fromDir == "internal/cli" && toDir == "internal/app" {
				t.Errorf("%s imports internal/app; CLI must not depend on the Wails desktop shell", s.rel)
				continue
			}
			toTier := packageTier(toDir)
			if toTier > fromTier {
				t.Errorf("%s (tier %d) imports higher-tier package %s (tier %d)", s.rel, fromTier, toDir, toTier)
				continue
			}
			edge := fromDir + "->" + toDir
			if _, listed := legacyCrossTierEdges[edge]; listed {
				seenLegacy[edge] = true
				continue
			}
			// internal/runtime should stay independent of internal/plugin/*
			// (the one pre-existing edge is tracked in legacyCrossTierEdges).
			if fromDir == "internal/runtime" && (toDir == "internal/plugin" || strings.HasPrefix(toDir, "internal/plugin/")) {
				t.Errorf("%s imports %s; runtime must not add new dependencies on plugin packages", s.rel, toDir)
			}
		}
	}
	for edge := range legacyCrossTierEdges {
		if !seenLegacy[edge] {
			t.Errorf("legacyCrossTierEdges entry %s is gone; remove it to tighten the layering ratchet", edge)
		}
	}
}
