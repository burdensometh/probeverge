package control

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadDemoConfigAndStart(t *testing.T) {
	file, err := os.Open("../../configs/demo.json")
	if err != nil {
		t.Fatal(err)
	}
	config, err := LoadConfig(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now
	service, routes, err := config.Start(now)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if len(routes) != 1 || routes[0].Definition.MaxDatagram != 1437 {
		t.Fatalf("unexpected routes %#v", routes)
	}
}

func TestConfigRejectsUnknownField(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "bad-*.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"version":1,"unknown":true}`); err != nil {
		t.Fatal(err)
	}
	file.Seek(0, 0)
	_, err = LoadConfig(file)
	file.Close()
	if err == nil {
		t.Fatal("unknown config field accepted")
	}
}

func TestConfigStartWiresRecoveryJournals(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	configJSON := `{
  "version": 1,
  "journal": {
    "path": "` + filepath.Join(dir, "evidence.journal") + `",
    "assembly_path": "` + filepath.Join(dir, "assembly.journal") + `"
  }
}`
	if err := os.WriteFile(configPath, []byte(configJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := LoadConfigFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if config.Journal.Path == "" || config.Journal.AssemblyPath == "" {
		t.Fatalf("journal paths not decoded: %#v", config.Journal)
	}
	service, routes, err := config.Start(time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if len(routes) != 0 {
		t.Fatalf("expected no configured routes, got %d", len(routes))
	}
	report, err := service.Recover()
	if err != nil {
		t.Fatalf("recovery on empty state dir failed: %v", err)
	}
	if report.EvidenceCommits != 0 || report.Events != 0 {
		t.Fatalf("expected empty recovery report, got %#v", report)
	}
	if _, err := os.Stat(filepath.Join(dir, "evidence.journal")); err != nil {
		t.Fatalf("evidence journal not created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "assembly.journal")); err != nil {
		t.Fatalf("assembly journal not created: %v", err)
	}
}
