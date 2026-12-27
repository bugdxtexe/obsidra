package server

import "testing"

func TestNormalizeRaceRequestsExpandsSingleTemplateRepeat(t *testing.T) {
	reqs, err := normalizeRaceRequests(raceProbeArgs{
		Action: "burst", URL: "https://app.test/api/redeem", Method: "post", Repeat: 3,
	}, "burst")
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 3 {
		t.Fatalf("requests = %d, want 3", len(reqs))
	}
	for _, req := range reqs {
		if req.Method != "POST" || req.URL != "https://app.test/api/redeem" {
			t.Fatalf("normalized request = %+v", req)
		}
	}
}

func TestNormalizeRaceRequestsRejectsRepeatOnListAndEmptyURL(t *testing.T) {
	if _, err := normalizeRaceRequests(raceProbeArgs{
		Action: "burst", Requests: []raceRequestSpec{{URL: "https://app.test/a"}, {URL: "https://app.test/b"}}, Repeat: 2,
	}, "burst"); err == nil {
		t.Fatal("repeat on an explicit list was accepted")
	}
	if _, err := normalizeRaceRequests(raceProbeArgs{Action: "sequence"}, "sequence"); err == nil {
		t.Fatal("empty request template was accepted")
	}
}
