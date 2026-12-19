package db

import "testing"

// A cell that recorded a confirmed vulnerability stays vulnerable: a later clean
// retest or follow-up on the same cell must not hide it or replace its evidence.
func TestFrontierVulnerableCellIsNotDowngradedPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("frontier monotonic", "keep vulnerable cells", TaskCreateOptions{
		TaskMode:            TaskModeCoverage,
		CoverageRiskClasses: []string{"injection"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	const surface = "https://shop.example.test/api/search"
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{URL: surface, Method: "GET", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(task.ID, "subdomain", "shop.example.test", "test scope"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil {
		t.Fatal(err)
	}

	record := func(outcome, evidence string) {
		t.Helper()
		if err := as.RecordCoverage(task.ID, CoverageEntry{Surface: surface, RiskArea: "injection", Outcome: outcome, Evidence: evidence}); err != nil {
			t.Fatal(err)
		}
	}
	cell := func() (state, evidence string) {
		t.Helper()
		if err := d.QueryRow(`SELECT state, COALESCE(evidence,'') FROM coverage_frontier
WHERE task_id=$1 AND surface=$2 AND risk_area='injection' AND actor=''`, task.ID, surface).Scan(&state, &evidence); err != nil {
			t.Fatal(err)
		}
		return state, evidence
	}

	record(OutcomeReported, "finding#7")
	if state, _ := cell(); state != FrontierStateVulnerable {
		t.Fatalf("after a reported finding the cell is %q, want vulnerable", state)
	}
	record(OutcomeNoIssueFound, "fact#8")
	record(OutcomeNeedsFollowUp, "")
	if state, evidence := cell(); state != FrontierStateVulnerable || evidence != "finding#7" {
		t.Fatalf("later outcomes downgraded the vulnerable cell: state=%q evidence=%q", state, evidence)
	}
}
