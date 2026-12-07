package control

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestLoadGovernedConfigWithPerRouteBudgets(t *testing.T) {
	file, err := os.Open("../../configs/governed.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	config, err := LoadConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Routes) != 2 {
		t.Fatalf("routes=%d", len(config.Routes))
	}
	first := config.Routes[0]
	if first.Governance == nil || first.Governance.ProbeTimeBudget != Duration(2*time.Second) {
		t.Fatalf("route A governance=%#v", first.Governance)
	}
	policy, err := first.Governance.Policy()
	if err != nil {
		t.Fatal(err)
	}
	if !policy.LowPeak.Enabled || len(policy.LowPeak.Windows) != 1 || policy.LowPeak.Windows[0].Start != "01:00" {
		t.Fatalf("low peak policy=%#v", policy.LowPeak)
	}
	if policy.LateWindow() != 2*time.Minute {
		t.Fatalf("late window=%s", policy.LateWindow())
	}
	second := config.Routes[1]
	if second.Governance == nil || second.Governance.ProbeTimeBudget != Duration(500*time.Millisecond) || second.Governance.LowPeak != nil {
		t.Fatalf("route B governance=%#v", second.Governance)
	}
}

func TestDurationAcceptsStringAndNanosecondNumber(t *testing.T) {
	var stringForm struct {
		Wait Duration `json:"wait"`
	}
	if err := json.Unmarshal([]byte(`{"wait":"250ms"}`), &stringForm); err != nil {
		t.Fatal(err)
	}
	if time.Duration(stringForm.Wait) != 250*time.Millisecond {
		t.Fatalf("string duration=%s", time.Duration(stringForm.Wait))
	}
	var numberForm struct {
		Wait Duration `json:"wait"`
	}
	if err := json.Unmarshal([]byte(`{"wait":1500000000}`), &numberForm); err != nil {
		t.Fatal(err)
	}
	if time.Duration(numberForm.Wait) != 1500*time.Millisecond {
		t.Fatalf("number duration=%s", time.Duration(numberForm.Wait))
	}
	var nullForm struct {
		Wait Duration `json:"wait"`
	}
	if err := json.Unmarshal([]byte(`{"wait":null}`), &nullForm); err != nil {
		t.Fatal(err)
	}
	if nullForm.Wait != 0 {
		t.Fatal("null duration must be zero")
	}
}
