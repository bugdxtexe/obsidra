package server

import "testing"

func TestToolTriggerDedupKeyMobilePerApp(t *testing.T) {
	passenger, ok := toolTriggerDedupKey("mobile_pentest", "request_mobile_pentest", 177,
		`{"app":"com.grabtaxi.passenger","objective":"deep links"}`)
	if !ok || passenger == "" {
		t.Fatalf("passenger handoff was not dedup-keyed: key=%q ok=%v", passenger, ok)
	}
	passengerDup, _ := toolTriggerDedupKey("mobile_pentest", "request_mobile_pentest", 177,
		`{"app":"com.grabtaxi.passenger","objective":"different objective"}`)
	if passengerDup != passenger {
		t.Fatalf("duplicate passenger handoff key = %q, want %q", passengerDup, passenger)
	}
	driver, _ := toolTriggerDedupKey("mobile_pentest", "request_mobile_pentest", 177,
		`{"app":"com.grabtaxi.driver2","objective":"deep links"}`)
	if driver == passenger {
		t.Fatalf("different mobile apps collapsed to the same dedup key %q", driver)
	}

	recon1, ok := toolTriggerDedupKey("recon_hunter", requestDeepReconToolName, 177, `{}`)
	if !ok || recon1 == "" {
		t.Fatalf("deep recon handoff was not dedup-keyed: key=%q ok=%v", recon1, ok)
	}
	recon2, _ := toolTriggerDedupKey("recon_hunter", requestDeepReconToolName, 177, `{"note":"other"}`)
	if recon2 != recon1 {
		t.Fatalf("deep recon key = %q, want task-level key %q", recon2, recon1)
	}

	if key, ok := toolTriggerDedupKey("worker", "report_finding", 177, `{}`); ok || key != "" {
		t.Fatalf("report_finding unexpectedly dedup-keyed: key=%q ok=%v", key, ok)
	}
}
