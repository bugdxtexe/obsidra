package db

import "testing"

func TestCVSSBandForScoreAndDelta(t *testing.T) {
	cases := []struct {
		score float64
		band  string
	}{
		{10.0, "critical"}, {9.0, "critical"}, {8.9, "high"}, {7.0, "high"},
		{6.9, "medium"}, {4.0, "medium"}, {3.9, "low"}, {0.1, "low"}, {0.0, ""},
	}
	for _, c := range cases {
		if got := CVSSBandForScore(c.score); got != c.band {
			t.Errorf("CVSSBandForScore(%.1f) = %q, want %q", c.score, got, c.band)
		}
	}
	for _, c := range []struct{ reported, assessed, want string }{
		{"high", "high", "same as reported (high)"},
		{"medium", "high", "up 1 band(s): reported medium -> assessed high"},
		{"high", "medium", "down 1 band(s): reported high -> assessed medium"},
		{"critical", "low", "down 3 band(s): reported critical -> assessed low"},
	} {
		if got := CVSSSeverityDelta(c.reported, c.assessed); got != c.want {
			t.Errorf("CVSSSeverityDelta(%q,%q) = %q, want %q", c.reported, c.assessed, got, c.want)
		}
	}
}

func TestFindingCVSSUpsertGetAndValidation(t *testing.T) {
	d := openScratchDB(t, "_finding_cvss_it")
	task, err := d.CreateTask("cvss task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "idor", "cross-tenant read", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cv, err := d.GetFindingCVSS(fid); err != nil || cv != nil {
		t.Fatalf("new finding cvss = %+v err=%v, want nil/nil", cv, err)
	}
	// Record a high-band CVSS on a finding the reporter filed as medium: the
	// stored delta compares assessed band vs reported severity.
	if err := d.UpsertFindingCVSS(&FindingCVSS{
		FindingID: fid, Vector: "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", Score: 8.1,
		Band: "high", Reasoning: "cross-tenant write with low privileges", ReportedSeverity: "medium",
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	cv, err := d.GetFindingCVSS(fid)
	if err != nil || cv == nil {
		t.Fatalf("get: %+v err=%v", cv, err)
	}
	if cv.Vector != "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N" || cv.Score != 8.1 || cv.Band != "high" ||
		cv.Reasoning == "" || cv.ReportedSeverity != "medium" || cv.Delta != "up 1 band(s): reported medium -> assessed high" {
		t.Fatalf("stored cvss = %+v", cv)
	}
	// Re-triage overwrites the record (one row per finding).
	if err := d.UpsertFindingCVSS(&FindingCVSS{
		FindingID: fid, Vector: "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", Score: 5.4,
		Band: "medium", Reasoning: "limited read only", ReportedSeverity: "medium",
	}); err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	cv, _ = d.GetFindingCVSS(fid)
	if cv == nil || cv.Score != 5.4 || cv.Band != "medium" || cv.Delta != "same as reported (medium)" {
		t.Fatalf("overwritten cvss = %+v", cv)
	}
	// Validation: band must match the score, vector is required, score 0-10.
	bad := []FindingCVSS{
		{FindingID: fid, Vector: "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", Score: 5.4, Band: "high", Reasoning: "x"},
		{FindingID: fid, Vector: "", Score: 5.4, Band: "medium", Reasoning: "x"},
		{FindingID: fid, Vector: "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", Score: 11, Band: "critical", Reasoning: "x"},
		{FindingID: fid, Vector: "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", Score: 5.4, Band: "severe", Reasoning: "x"},
	}
	for i, b := range bad {
		if err := d.UpsertFindingCVSS(&b); err == nil {
			t.Errorf("invalid cvss #%d accepted: %+v", i, b)
		}
	}
}
