package control

import (
	"os"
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
