package config

import (
	"path/filepath"
	"testing"
)

func TestLoadOrDefaultAndSave(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "nested", "config.json")

	cfg, loaded, err := LoadOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrDefault missing failed: %v", err)
	}
	if loaded {
		t.Fatalf("expected loaded=false for missing file")
	}
	if cfg.ProxyListen != "127.0.0.1:1180" || cfg.PACListen != "127.0.0.1:1181" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.CFOptimize == nil || cfg.CFOptimize.SampleCount != 208 || cfg.CFOptimize.TopCount != 15 {
		t.Fatalf("unexpected CF defaults: %+v", cfg.CFOptimize)
	}
	if !cfg.AutoSelectEnabled() {
		t.Fatalf("expected AutoSelectEnabled default to be true")
	}
	if cfg.AutoSelect == nil || cfg.AutoSelect.ProbeIntervalSeconds != 30 || cfg.AutoSelect.ProbeTimeoutMs != 4000 || cfg.AutoSelect.FailoverTimeoutMs != 3500 || cfg.AutoSelect.ProbeTarget != "https://www.gstatic.com/generate_204" {
		t.Fatalf("unexpected AutoSelect defaults: %+v", cfg.AutoSelect)
	}

	disabled := false
	cfg.AutoSelect.Enabled = &disabled
	cfg.AutoSelect.ProbeIntervalSeconds = 45
	cfg.AutoSelect.FailoverTimeoutMs = 2500
	cfg.ActiveNode = "TestNode"
	cfg.Nodes = []string{"direct://local#TestNode"}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	reloaded, loaded2, err := LoadOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrDefault existing failed: %v", err)
	}
	if !loaded2 {
		t.Fatalf("expected loaded=true for saved file")
	}
	if reloaded.ActiveNode != "TestNode" || len(reloaded.Nodes) != 1 || reloaded.Nodes[0] != "direct://local#TestNode" {
		t.Fatalf("reloaded mismatch: %+v", reloaded)
	}
	if reloaded.AutoSelectEnabled() {
		t.Fatalf("expected reloaded AutoSelectEnabled=false")
	}
	if reloaded.AutoSelect.ProbeIntervalSeconds != 45 || reloaded.AutoSelect.FailoverTimeoutMs != 2500 {
		t.Fatalf("reloaded AutoSelect mismatch: %+v", reloaded.AutoSelect)
	}
}
