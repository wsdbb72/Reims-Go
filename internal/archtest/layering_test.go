package archtest

import (
	"strconv"
	"strings"
	"testing"
)

func isSubtree(dir, root string) bool {
	return dir == root || strings.HasPrefix(dir, root+"/")
}

// packageTier assigns every repository package to a downward-only architectural
// tier so lower layers cannot silently pull in orchestration or entrypoint code.
//
//	0: pkg/*              (public zero-domain-dep contracts & primitives)
//	1: leaf internal/*    (config, host, netproxy, fetch, qmp, control, etc.)
//	2: domain internal/*  (driver, runtime, plugin, guesttools, lifecycle, macos)
//	3: internal/service/* (shared GUI/CLI/control application services)
//	4: entrypoints        (main, internal/cli/..., internal/app/...)
func packageTier(dir string) int {
	switch {
	case isSubtree(dir, "pkg"):
		return 0
	case dir == "." || isSubtree(dir, "internal/app") || isSubtree(dir, "internal/cli"):
		return 4
	case isSubtree(dir, "internal/service"):
		return 3
	case isSubtree(dir, "internal/driver") ||
		isSubtree(dir, "internal/runtime") ||
		isSubtree(dir, "internal/plugin") ||
		isSubtree(dir, "internal/guesttools") ||
		isSubtree(dir, "internal/appwindow") ||
		isSubtree(dir, "internal/lifecycle") ||
		isSubtree(dir, "internal/datamigrate") ||
		isSubtree(dir, "internal/dataroot") ||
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

func moduleImportPaths(s source) []string {
	var out []string
	for _, imp := range s.file.Imports {
		if imp.Path == nil {
			continue
		}
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || !strings.HasPrefix(p, modulePath+"/") {
			continue
		}
		out = append(out, strings.TrimPrefix(p, modulePath+"/"))
	}
	return out
}

func TestPackageLayeringDAG(t *testing.T) {
	seenLegacy := map[string]bool{}
	for _, s := range sources(t) {
		if s.isTest() || strings.HasPrefix(s.rel, "scripts/") {
			continue
		}
		fromDir := s.dir()
		if isSubtree(fromDir, "internal/testutil") {
			continue
		}
		fromTier := packageTier(fromDir)
		for _, toDir := range moduleImportPaths(s) {
			// Production code may never import internal/testutil.
			if isSubtree(toDir, "internal/testutil") {
				t.Errorf("%s imports test-only package %s", s.rel, toDir)
				continue
			}
			// CLI subtree must stay independent of the Wails desktop app subtree.
			if isSubtree(fromDir, "internal/cli") && isSubtree(toDir, "internal/app") {
				t.Errorf("%s imports %s; CLI must not depend on the Wails desktop shell", s.rel, toDir)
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
			if isSubtree(fromDir, "internal/runtime") && isSubtree(toDir, "internal/plugin") {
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
