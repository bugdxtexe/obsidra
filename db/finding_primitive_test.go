package db

import "testing"

func TestFindingPrimitiveStatusIsValidButNotDeliverable(t *testing.T) {
	if !ValidFindingStatus(FindingPrimitive) {
		t.Fatal("primitive must be a valid finding status")
	}
	if DeliverableFindingStatus(FindingPrimitive) {
		t.Fatal("primitive must not be deliverable until promoted to confirmed")
	}
	if !DeliverableFindingStatus(FindingConfirmed) {
		t.Fatal("confirmed must remain deliverable")
	}
}
