package history

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/s-humphreys/patchwright/pkg/sink"
)

var t0 = time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)

func view(image, class, team, priority string) sink.FindingView {
	repo := image[:strings.LastIndex(image, ":")]
	return sink.FindingView{
		Image: image, Repository: repo, Tag: strings.TrimPrefix(strings.TrimPrefix(image, repo), ":"),
		Owner:      sink.OwnerView{Class: class, Team: team},
		Actionable: true, Priority: priority, Rule: "any-critical",
		Counts: map[string]int{"critical": 2, "high": 5}, Risk: 700,
		RemediationChecked: true,
		Upgrade:            &sink.UpgradeView{Kind: "helm", Name: "nginx", Current: "1.0", Latest: "1.2", Available: true, Resolved: true},
		Liveness:           &sink.LivenessView{Live: true},
		Dimensions:         map[string][]string{"account": {"Production UK"}, "namespace": {"orders"}},
		Vulns: []sink.VulnView{
			{ID: "CVE-2026-1", Severity: "critical", KEV: true, EPSS: 0.7},
			{ID: "CVE-2026-2", Severity: "high", FixAvailable: true},
		},
	}
}

func fixed(v sink.FindingView) sink.FindingView {
	v.Actionable = false
	v.Counts = map[string]int{}
	v.Upgrade = &sink.UpgradeView{Kind: "helm", Name: "nginx", Current: "1.2", Latest: "1.2", Available: false, Resolved: true}
	return v
}

func TestSnapshotsGroupByTargetNameNotVersion(t *testing.T) {
	a := view("acr.io/app:1", "eng", "orders", "high")
	b := view("acr.io/app:2", "eng", "orders", "urgent")
	b.Upgrade.Latest = "1.3" // a second deployment sees a newer release; same item
	b.Signals = []string{"kev", "in-flight"}
	b.TopEPSS = 0.7
	b.FixableCritical = 1
	other := view("acr.io/app:2", "eng", "billing", "low")
	suppressed := view("acr.io/lib:1", "eng", "orders", "low")
	suppressed.Suppressed = true

	got := Snapshots([]sink.FindingView{a, b, other, suppressed}, map[string][]string{"acr.io/app": {"DVOP-1"}})
	if len(got) != 2 {
		t.Fatalf("want 2 items, got %d: %+v", len(got), got)
	}
	orders := got[1]
	if orders.Key != Key("eng", "orders", "acr.io/app", "nginx") {
		t.Errorf("key = %q", orders.Key)
	}
	if orders.Priority != "urgent" || orders.TargetVersion != "1.3" {
		t.Errorf("lead should be the urgent deployment: %+v", orders)
	}
	want := []string{"epss-high", "fixable-critical", "kev"}
	if !reflect.DeepEqual(orders.Signals, want) {
		t.Errorf("signals = %v, want %v (transient in-flight dropped, derived ones added)", orders.Signals, want)
	}
	if !reflect.DeepEqual(orders.Tickets, []string{"DVOP-1"}) || !orders.Ticketed() {
		t.Errorf("tickets = %v", orders.Tickets)
	}
	if len(orders.Images) != 2 || orders.Critical != 2 || orders.Counts["high"] != 5 || orders.Kind != "helm" {
		t.Errorf("images/counts/kind wrong: %+v", orders)
	}
	if !reflect.DeepEqual(orders.Accounts, []string{"Production UK"}) || !reflect.DeepEqual(orders.Namespaces, []string{"orders"}) {
		t.Errorf("placement wrong: %+v", orders)
	}
	if len(orders.CVEs) != 2 || orders.CVEs[0].ID != "CVE-2026-1" || !orders.CVEs[0].KEV || orders.CVEs[0].EPSS != 0.7 || !orders.CVEs[1].FixAvailable {
		t.Errorf("cves should be the union with the worst reading: %+v", orders.CVEs)
	}
}

func TestChangedRecordsCVEMovement(t *testing.T) {
	v := view("acr.io/app:1", "eng", "orders", "high")
	prev := Snapshots([]sink.FindingView{v}, nil)[0]
	v.Vulns = []sink.VulnView{{ID: "CVE-2026-2", Severity: "high"}, {ID: "CVE-2026-3", Severity: "critical"}}
	cur := Snapshots([]sink.FindingView{v}, nil)
	events, _ := Diff(Input{Open: []State{openState(1, prev, t0)}, Current: cur, Views: []sink.FindingView{v}, Now: t0})
	if len(events) != 1 || events[0].Kind != KindChanged {
		t.Fatalf("want a changed event, got %+v", events)
	}
	p := events[0].Payload
	if !reflect.DeepEqual(p.CVEsAdded, []string{"CVE-2026-3"}) || !reflect.DeepEqual(p.CVEsRemoved, []string{"CVE-2026-1"}) {
		t.Errorf("cve movement = +%v -%v", p.CVEsAdded, p.CVEsRemoved)
	}
}

func TestSummariseCountsTheEstate(t *testing.T) {
	a := view("acr.io/app:1", "eng", "orders", "high")
	b := view("acr.io/lib:1", "eng", "billing", "low")
	b.Actionable = false
	c := view("acr.io/sup:1", "eng", "billing", "low")
	c.Suppressed = true
	items := Snapshots([]sink.FindingView{a, b, c}, nil)
	got := Summarise(t0, t0.Add(time.Minute), []sink.FindingView{a, b, c}, items, map[string]int{"findings": 3})
	if got.Findings != 2 || got.Actionable != 1 || got.ItemCount != 1 {
		t.Errorf("headline = %+v", got)
	}
	if got.Counts["critical"] != 4 || got.ActionableCounts["critical"] != 2 {
		t.Errorf("counts = %v actionable %v (suppressed excluded, summed not maxed)", got.Counts, got.ActionableCounts)
	}
	if got.DistinctCVEs != 2 || got.DistinctKEV != 1 || got.DistinctEPSSHigh != 1 || got.Summary == nil || len(got.Items) != 1 {
		t.Errorf("detail = %+v", got)
	}
}

// The stored item list leaves out CVEs, which were nearly all of its size; the
// caller's items keep them, because the diff that follows reads them.
func TestSummariseStoresItemsWithoutCVEs(t *testing.T) {
	a := view("acr.io/app:1", "eng", "orders", "high")
	items := Snapshots([]sink.FindingView{a}, nil)
	if len(items) != 1 || len(items[0].CVEs) == 0 {
		t.Fatalf("fixture should carry CVEs: %+v", items)
	}
	got := Summarise(t0, t0.Add(time.Minute), []sink.FindingView{a}, items, nil)
	if len(got.Items) != 1 {
		t.Fatalf("items = %+v", got.Items)
	}
	if got.Items[0].CVEs != nil {
		t.Errorf("stored item carries %d CVEs, want none", len(got.Items[0].CVEs))
	}
	want := items[0]
	want.CVEs = nil
	if !reflect.DeepEqual(got.Items[0], want) {
		t.Errorf("stored item lost more than its CVEs:\n got %+v\nwant %+v", got.Items[0], want)
	}
	if len(items[0].CVEs) == 0 {
		t.Error("the caller's items lost their CVEs: the diff reads them")
	}
	if got.DistinctCVEs == 0 {
		t.Error("distinct CVE count must still be taken from the findings")
	}
}

func openState(id int64, s Snapshot, openedAt time.Time) State {
	return State{ID: id, OpenedAt: openedAt, Opened: s, Current: s}
}

func TestDiffOpensNewItems(t *testing.T) {
	cur := Snapshots([]sink.FindingView{view("acr.io/app:1", "eng", "orders", "high")}, nil)
	events, _ := Diff(Input{Current: cur, Now: t0})
	if len(events) != 1 || events[0].Kind != KindOpened || events[0].Payload.Snapshot == nil {
		t.Fatalf("want one opened event with a snapshot, got %+v", events)
	}
	if events[0].ItemID != 0 {
		t.Errorf("opened events carry no item id yet")
	}
}

func TestDiffRecordsChangesWhileOpen(t *testing.T) {
	v := view("acr.io/app:1", "eng", "orders", "high")
	prev := Snapshots([]sink.FindingView{v}, nil)[0]
	v.Priority = "urgent"
	v.Signals = []string{"kev"}
	v.TopEPSS = 0.9
	cur := Snapshots([]sink.FindingView{v}, nil)

	events, _ := Diff(Input{Open: []State{openState(7, prev, t0.AddDate(0, 0, -3))}, Current: cur, Views: []sink.FindingView{v}, Now: t0})
	if len(events) != 1 || events[0].Kind != KindChanged || events[0].ItemID != 7 {
		t.Fatalf("want one changed event for item 7, got %+v", events)
	}
	p := events[0].Payload
	if !reflect.DeepEqual(p.SignalsAdded, []string{"epss-high", "kev"}) {
		t.Errorf("signals added = %v", p.SignalsAdded)
	}
	if len(p.Changes) != 3 || p.Changes[0] != "priority: high -> urgent" {
		t.Errorf("changes = %v", p.Changes)
	}
	if p.Snapshot == nil || p.Snapshot.Priority != "urgent" {
		t.Errorf("changed event should carry the new state")
	}

	// A second identical run is silent.
	again, _ := Diff(Input{Open: []State{openState(7, cur[0], t0)}, Current: cur, Views: []sink.FindingView{v}, Now: t0.Add(time.Hour)})
	if len(again) != 0 {
		t.Errorf("no movement should produce no events, got %+v", again)
	}
}

func TestSnapshotsStoredWithExposureStillReadAndDoNotChange(t *testing.T) {
	v := view("acr.io/app:1", "eng", "orders", "high")
	v.Signals = []string{"kev"}
	cur := Snapshots([]sink.FindingView{v}, nil)

	// A row written before exposure was removed: the field is unknown now and the
	// signal is no longer derived.
	stored := strings.Replace(mustJSON(t, cur[0]), `"signals":[`, `"exposure":"public","signals":["exposed",`, 1)
	var prev Snapshot
	if err := json.Unmarshal([]byte(stored), &prev); err != nil {
		t.Fatalf("an old snapshot must still decode: %v", err)
	}
	if !prev.Has("exposed") {
		t.Fatalf("fixture did not carry the retired signal: %s", stored)
	}

	st := openState(3, prev, t0.AddDate(0, 0, -1))
	events, _ := Diff(Input{Open: []State{st}, Current: cur, Views: []sink.FindingView{v}, Now: t0})
	if len(events) != 0 {
		t.Errorf("losing a retired signal is not movement, got %+v", events)
	}
	if got := openSummary([]State{st}, t0).BySignal; got["exposed"] != 0 || got["kev"] != 1 {
		t.Errorf("open by_signal = %v, want kev only", got)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDiffResolvesWithEvidence(t *testing.T) {
	v := view("acr.io/app:1", "eng", "orders", "high")
	prev := Snapshots([]sink.FindingView{v}, map[string][]string{"acr.io/app": {"DVOP-9"}})[0]
	now := fixed(v)
	opened := t0.AddDate(0, 0, -40)

	events, _ := Diff(Input{
		Open: []State{openState(3, prev, opened)}, Current: nil, Views: []sink.FindingView{now},
		OpenTickets: nil, Now: t0,
	})
	if len(events) != 2 {
		t.Fatalf("want resolved + ticket_closed, got %+v", events)
	}
	res := events[0]
	if res.Kind != KindResolved || res.ItemID != 3 {
		t.Fatalf("want resolved for item 3, got %+v", res)
	}
	if res.Payload.Evidence != "acr.io/app is on 1.2." {
		t.Errorf("evidence = %q", res.Payload.Evidence)
	}
	if !res.Payload.Ticketed || res.Payload.DaysOpen == nil || *res.Payload.DaysOpen != 40 {
		t.Errorf("ticketed/days wrong: %+v", res.Payload)
	}
	if res.Payload.Opened == nil || res.Payload.Opened.Key != prev.Key {
		t.Errorf("resolved must carry the opening snapshot for classification")
	}
	tc := events[1]
	if tc.Kind != KindTicketClosed || tc.Payload.Ticket != "DVOP-9" || tc.Payload.EvidenceAtClose == nil || !*tc.Payload.EvidenceAtClose {
		t.Errorf("ticket closed with evidence expected, got %+v", tc)
	}
	if tc.Payload.Reason != "" {
		t.Errorf("a ticket nobody told us about was closed by a person: reason should be empty, got %q", tc.Payload.Reason)
	}

	// The same close, but patchwright did it and said why.
	again, _ := Diff(Input{
		Open: []State{openState(3, prev, opened)}, Views: []sink.FindingView{now},
		ClosedReasons: map[string]string{"DVOP-9": "not-running"}, Now: t0,
	})
	if again[1].Payload.Reason != "not-running" {
		t.Errorf("reason should be carried onto the ticket_closed event: %+v", again[1].Payload)
	}
}

func TestDiffLapsesWithoutEvidence(t *testing.T) {
	v := view("acr.io/app:1", "eng", "orders", "high")
	prev := Snapshots([]sink.FindingView{v}, nil)[0]
	st := openState(3, prev, t0.AddDate(0, 0, -5))

	cases := []struct {
		name   string
		views  []sink.FindingView
		reason string
	}{
		{"not reported", nil, "no longer reported"},
		{"still available", []sink.FindingView{func() sink.FindingView { x := v; x.Actionable = false; return x }()}, "still has 1.2 available"},
		{"not running", []sink.FindingView{func() sink.FindingView { x := fixed(v); x.Liveness = &sink.LivenessView{Live: false}; return x }()}, "no longer running"},
		{"unresolved", []sink.FindingView{func() sink.FindingView { x := fixed(v); x.Upgrade.Resolved = false; return x }()}, "could not be resolved"},
		{"unchecked", []sink.FindingView{func() sink.FindingView { x := fixed(v); x.RemediationChecked = false; return x }()}, "not checked"},
		{"no liveness", []sink.FindingView{func() sink.FindingView { x := fixed(v); x.Liveness = nil; return x }()}, "liveness"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			events, _ := Diff(Input{Open: []State{st}, Views: c.views, LapseAfter: 1, Now: t0})
			if len(events) != 1 || events[0].Kind != KindLapsed {
				t.Fatalf("want lapsed, got %+v", events)
			}
			if !strings.Contains(events[0].Payload.Reason, c.reason) {
				t.Errorf("reason %q should mention %q", events[0].Payload.Reason, c.reason)
			}
			if events[0].Payload.Evidence != "" {
				t.Errorf("a lapse carries no evidence")
			}
		})
	}
}

func TestDiffReassignsRatherThanClosing(t *testing.T) {
	v := view("acr.io/app:1", "eng", "orders", "high")
	prev := Snapshots([]sink.FindingView{v}, nil)[0]
	v.Owner.Team = "payments"
	cur := Snapshots([]sink.FindingView{v}, nil)

	events, _ := Diff(Input{Open: []State{openState(5, prev, t0)}, Current: cur, Views: []sink.FindingView{v}, Now: t0})
	if len(events) != 1 || events[0].Kind != KindReassigned || events[0].ItemID != 5 {
		t.Fatalf("want a single reassigned event, got %+v", events)
	}
	p := events[0].Payload
	if p.From.Team != "orders" || p.To.Team != "payments" || p.Snapshot.Key != cur[0].Key {
		t.Errorf("reassignment payload wrong: %+v", p)
	}
}

func TestTicketEventsAttributeByImage(t *testing.T) {
	a := Snapshots([]sink.FindingView{view("acr.io/app:1", "eng", "orders", "high")}, nil)[0]
	b := Snapshots([]sink.FindingView{view("acr.io/other:1", "eng", "orders", "high")}, nil)[0]
	open := []State{openState(1, a, t0), openState(2, b, t0)}
	events := TicketEvents(open, []TicketWrite{{Key: "DVOP-1", Action: "create", Images: []string{"acr.io/app:1"}}}, t0)
	if len(events) != 1 || events[0].ItemID != 1 || events[0].Payload.Ticket != "DVOP-1" {
		t.Fatalf("want one ticket_raised on item 1, got %+v", events)
	}
}

// A ticket draft names bare repositories, never a tag or a registry: this is what a
// real create looks like, and what the item must be found by.
func TestTicketEventsAttributeByBareRepository(t *testing.T) {
	f := view("acr.io/umbraco:1.2.3", "eng", "orders", "high")
	f.Registry, f.Repository, f.Tag = "acr.io", "umbraco", "1.2.3"
	other := view("acr.io/other:1", "eng", "orders", "high")
	other.Registry, other.Repository = "acr.io", "other"
	a := Snapshots([]sink.FindingView{f}, nil)[0]
	b := Snapshots([]sink.FindingView{other}, nil)[0]
	open := []State{openState(1, a, t0), openState(2, b, t0)}
	events := TicketEvents(open, []TicketWrite{{Key: "DVOP-4475", Action: "create", Images: []string{"umbraco"}}}, t0)
	if len(events) != 1 || events[0].ItemID != 1 || events[0].Payload.Ticket != "DVOP-4475" {
		t.Fatalf("want one ticket_raised on the umbraco item, got %+v", events)
	}
}

func TestRiskStats(t *testing.T) {
	items := []Snapshot{{Risk: 10}, {Risk: 30, Priority: "urgent", Signals: []string{"kev"}}, {Risk: 20}}
	r := Risk(items)
	if r.Items != 3 || r.Sum != 60 || r.Max != 30 || r.P50 != 20 || r.Urgent != 1 || r.KnownExploited != 1 {
		t.Errorf("risk = %+v", r)
	}
	if Risk(nil).Items != 0 {
		t.Errorf("empty set is zero, not a panic")
	}
}

// A provider that drops a repository from one response and returns it in the next
// has said nothing about the work, so an absence is counted rather than recorded
// until it has lasted the grace period.
func TestDiffWaitsBeforeLapsing(t *testing.T) {
	v := view("acr.io/app:1", "eng", "orders", "high")
	prev := Snapshots([]sink.FindingView{v}, nil)[0]
	st := openState(3, prev, t0.AddDate(0, 0, -5))

	// First absence: no event, one mark starting the clock.
	events, marks := Diff(Input{Open: []State{st}, Now: t0})
	if len(events) != 0 || len(marks) != 1 || marks[0].ItemID != 3 || marks[0].Missing != 1 || marks[0].MissingSince == nil || !marks[0].MissingSince.Equal(t0) {
		t.Fatalf("first absence should mark, not lapse: events=%+v marks=%+v", events, marks)
	}

	// Second absence, still inside the default grace period.
	st.Missing, st.MissingSince = 1, ptrTime(t0)
	events, marks = Diff(Input{Open: []State{st}, Now: t0.Add(time.Hour)})
	if len(events) != 0 || len(marks) != 1 || marks[0].Missing != 2 || !marks[0].MissingSince.Equal(t0) {
		t.Fatalf("second absence keeps counting from the first: events=%+v marks=%+v", events, marks)
	}

	// Third absence: the grace period is spent.
	st.Missing = 2
	events, marks = Diff(Input{Open: []State{st}, Now: t0.Add(2 * time.Hour)})
	if len(marks) != 0 || len(events) != 1 || events[0].Kind != KindLapsed {
		t.Fatalf("third absence lapses: events=%+v marks=%+v", events, marks)
	}
	if events[0].Payload.MissedRuns != 3 || events[0].Payload.MissingSince == nil || !events[0].Payload.MissingSince.Equal(t0) {
		t.Errorf("the lapse should say how long it was missing: %+v", events[0].Payload)
	}

	// Back inside the window: the counter clears and nothing is recorded.
	st.Missing = 2
	cur := Snapshots([]sink.FindingView{v}, nil)
	events, marks = Diff(Input{Open: []State{st}, Current: cur, Views: []sink.FindingView{v}, Now: t0.Add(2 * time.Hour)})
	if len(events) != 0 || len(marks) != 1 || marks[0].Missing != 0 || marks[0].MissingSince != nil {
		t.Fatalf("a return within the grace period is silent and clears the mark: events=%+v marks=%+v", events, marks)
	}
}

// Evidence is positive data and is never made to wait.
func TestDiffResolvesImmediatelyDespiteGrace(t *testing.T) {
	v := view("acr.io/app:1", "eng", "orders", "high")
	prev := Snapshots([]sink.FindingView{v}, nil)[0]
	events, marks := Diff(Input{Open: []State{openState(3, prev, t0)}, Views: []sink.FindingView{fixed(v)}, Now: t0})
	if len(marks) != 0 || len(events) != 1 || events[0].Kind != KindResolved {
		t.Fatalf("evidence resolves on the first run: events=%+v marks=%+v", events, marks)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

// A ticket that leaves the open index is recorded closed once. The mark carries the
// new ticket list to the store, so the next run compares against what is open now
// rather than against the ticket that has already closed.
func TestDiffRecordsATicketCloseOnce(t *testing.T) {
	v := view("acr.io/app:1", "eng", "orders", "high")
	st := openState(3, Snapshots([]sink.FindingView{v}, map[string][]string{"acr.io/app": {"PROJ-1"}})[0], t0)
	cur := Snapshots([]sink.FindingView{v}, nil)

	closes := 0
	for run := 0; run < 3; run++ {
		events, marks := Diff(Input{Open: []State{st}, Current: cur, Views: []sink.FindingView{v}, Now: t0.Add(time.Duration(run+1) * time.Hour)})
		for _, e := range events {
			if e.Kind != KindTicketClosed || e.Payload.Ticket != "PROJ-1" {
				t.Fatalf("run %d: unexpected event %+v", run, e)
			}
			closes++
		}
		for _, m := range marks {
			if m.ItemID == st.ID && m.RefreshTickets {
				st.Current.Tickets = m.Tickets
			}
		}
	}
	if closes != 1 {
		t.Errorf("ticket_closed recorded %d times over three runs, want once", closes)
	}
	if len(st.Current.Tickets) != 0 {
		t.Errorf("stored tickets = %v, want none after the close", st.Current.Tickets)
	}
}

// A ticket that appears is stored against the item without a changed event, so its
// close can be recorded later.
func TestDiffFollowsTicketAdditionsWithoutAChange(t *testing.T) {
	v := view("acr.io/app:1", "eng", "orders", "high")
	st := openState(3, Snapshots([]sink.FindingView{v}, nil)[0], t0)
	cur := Snapshots([]sink.FindingView{v}, map[string][]string{"acr.io/app": {"PROJ-2"}})

	events, marks := Diff(Input{Open: []State{st}, Current: cur, Views: []sink.FindingView{v}, Now: t0.Add(time.Hour)})
	if len(events) != 0 {
		t.Errorf("a new ticket is not movement: %+v", events)
	}
	if len(marks) != 1 || !marks[0].RefreshTickets || !reflect.DeepEqual(marks[0].Tickets, []string{"PROJ-2"}) || marks[0].Missing != 0 {
		t.Fatalf("want one mark refreshing the tickets to PROJ-2, got %+v", marks)
	}

	st.Current.Tickets = marks[0].Tickets
	if _, marks := Diff(Input{Open: []State{st}, Current: cur, Views: []sink.FindingView{v}, Now: t0.Add(2 * time.Hour)}); len(marks) != 0 {
		t.Errorf("an unchanged ticket list needs no mark: %+v", marks)
	}
}

// When the index could not be read every item looks unticketed. That is not every
// ticket closing, so nothing is recorded and the stored lists are not touched, not
// even by an event that carries a snapshot.
func TestDiffRecordsNoClosesWhenTicketsAreUnavailable(t *testing.T) {
	app := view("acr.io/app:1", "eng", "orders", "high")
	lib := view("acr.io/lib:1", "eng", "orders", "high")
	gone := view("acr.io/old:1", "eng", "orders", "high")
	tickets := map[string][]string{"acr.io/app": {"PROJ-1"}, "acr.io/lib": {"PROJ-2"}, "acr.io/old": {"PROJ-3"}}
	stored := Snapshots([]sink.FindingView{app, lib, gone}, tickets)
	open := []State{openState(1, stored[0], t0), openState(2, stored[1], t0), openState(3, stored[2], t0)}

	lib.Priority = "urgent"
	views := []sink.FindingView{app, lib, fixed(gone)}
	cur := Snapshots(views, nil)

	events, marks := Diff(Input{Open: open, Current: cur, Views: views, TicketsUnavailable: true, Now: t0.Add(time.Hour)})
	kinds := map[Kind]int{}
	for _, e := range events {
		kinds[e.Kind]++
		if e.Kind == KindChanged && !reflect.DeepEqual(e.Payload.Snapshot.Tickets, []string{"PROJ-2"}) {
			t.Errorf("a changed snapshot must keep the stored tickets, got %v", e.Payload.Snapshot.Tickets)
		}
	}
	if kinds[KindTicketClosed] != 0 || kinds[KindChanged] != 1 || kinds[KindResolved] != 1 {
		t.Errorf("want one changed and one resolved and no ticket_closed, got %v", kinds)
	}
	for _, m := range marks {
		if m.RefreshTickets {
			t.Errorf("stored tickets must be left alone: %+v", m)
		}
	}

	// Without the flag the same input closes all three.
	events, _ = Diff(Input{Open: open, Current: cur, Views: views, Now: t0.Add(time.Hour)})
	closes := 0
	for _, e := range events {
		if e.Kind == KindTicketClosed {
			closes++
		}
	}
	if closes != 3 {
		t.Errorf("control: want three closes when the index was read and is empty, got %d", closes)
	}
}
