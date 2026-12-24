package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestReportFindingRequiresStructuredClaimFields(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	res, err := ts.addFinding().Call(context.Background(), json.RawMessage(`{"vulnclass":"IDOR","severity":"high","summary":"cross-tenant read","evidence":"GET /orders/42 as account B returned 200","description":"missing ownership check","impact":"account B reads account A's order","remediation":"enforce object ownership"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "structured claim fields") {
		t.Fatalf("report_finding without claim fields must be refused, err=%v res=%s", err, res.Flatten())
	}
}
