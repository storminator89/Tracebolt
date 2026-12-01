package api

import (
	"context"
	"errors"
	"fmt"
	"localrmm/internal/linuxprocesswatch"
	"localrmm/internal/store"
	"slices"
	"strings"
	"testing"
	"time"
)

type monitorProcessSource struct {
	now          time.Time
	input        linuxprocesswatch.Input
	err          error
	reads        int
	onRead       func()
	onDeviceRead func(context.Context, string) error
	deviceErrors map[string]error
}

func (f *monitorProcessSource) Now() time.Time { return f.now }
func (f *monitorProcessSource) WithLinuxProcessWatch(ctx context.Context, device string, names []string, epoch string, fn func(linuxprocesswatch.Input, func(time.Time) error) error) error {
	f.reads++
	if f.onRead != nil {
		f.onRead()
	}
	if f.onDeviceRead != nil {
		if e := f.onDeviceRead(ctx, device); e != nil {
			return e
		}
	}
	if f.err != nil {
		return f.err
	}
	if e := f.deviceErrors[device]; e != nil {
		return e
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	in := f.input
	in.DeviceID = device
	in.Epoch = epoch
	in.SourceToken = "processsource_" + epoch
	in.Counts = make([]linuxprocesswatch.Count, len(names))
	for i, n := range names {
		in.Counts[i] = linuxprocesswatch.Count{Name: n}
	}
	return fn(in, func(time.Time) error { return ctx.Err() })
}
func (f *monitorProcessSource) advance(seq int) {
	at := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC).Add(time.Duration(seq) * 10 * time.Second)
	f.now = at.Add(time.Second)
	f.input.Sample = &linuxprocesswatch.Generation{Sequence: fmt.Sprint(seq), GenerationID: fmt.Sprintf("sample_%032x", seq), ManifestHash: strings.Repeat("e", 64), CaptureStartedAt: at, CaptureFinishedAt: at, ReceivedAt: at, TotalRows: 1}
}
func setupProcessMonitor(t *testing.T, enable bool) (*Server, *linuxProcessWatchMonitor, *monitorProcessSource) {
	t.Helper()
	app := setup(t)
	f := &monitorProcessSource{input: linuxprocesswatch.Input{DeviceID: "agent_" + strings.Repeat("a", 32), Identity: strings.Repeat("b", 64), Authorized: true, Available: true, Reason: "none", AuthorityUntil: time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)}}
	f.advance(1)
	m, e := newLinuxProcessWatchMonitor(app.store, f)
	if e != nil {
		t.Fatal(e)
	}
	app.linuxProcessWatches = m
	if enable {
		e = f.WithLinuxProcessWatch(context.Background(), f.input.DeviceID, []string{"daemon"}, m.epoch, func(in linuxprocesswatch.Input, guard func(time.Time) error) error {
			r := linuxprocesswatch.ConfigureRequest{RequestID: fmt.Sprintf("processrequest_%032x", 1), SourceToken: in.SourceToken, Enabled: true, Names: []string{"daemon"}, ConsecutiveFailures: 2, RetentionAcknowledged: true}
			_, _, e := app.store.UpdateLinuxProcessWatches(context.Background(), in, &r, nil, false, f.Now, guard)
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
	}
	f.reads = 0
	return app, m, f
}
func processMonitorState(t *testing.T, app *Server, f *monitorProcessSource) *linuxprocesswatch.State {
	t.Helper()
	s, e := app.store.LinuxProcessWatchState(context.Background(), f.input.DeviceID)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func evalProcessMonitor(t *testing.T, m *linuxProcessWatchMonitor) {
	t.Helper()
	if e := m.evaluate(context.Background()); e != nil {
		t.Fatal(e)
	}
}
func TestLinuxProcessWatchMonitorDefaultOffNoReads(t *testing.T) {
	app, m, f := setupProcessMonitor(t, false)
	evalProcessMonitor(t, m)
	evalProcessMonitor(t, m)
	s := processMonitorState(t, app, f)
	if f.reads != 0 || s.Policy.Enabled || s.Revision != 0 {
		t.Fatal("default-off monitor read or adopted source", f.reads, s)
	}
}
func TestLinuxProcessWatchMonitorIndependentOfBrowser(t *testing.T) {
	app, m, f := setupProcessMonitor(t, true)
	evalProcessMonitor(t, m)
	if s := processMonitorState(t, app, f); s.Progress[0].FailureCount != 0 {
		t.Fatal("enabling generation counted")
	}
	for seq := 2; seq <= 3; seq++ {
		f.advance(seq)
		evalProcessMonitor(t, m)
	}
	s := processMonitorState(t, app, f)
	if len(s.Incidents) != 1 || s.Incidents[0].State != "open" || s.Incidents[0].Opening.Samples != 2 {
		t.Fatal("background monitor failed", s)
	}
	evalProcessMonitor(t, m)
	if len(processMonitorState(t, app, f).Incidents) != 1 {
		t.Fatal("same snapshot opened another incident")
	}
}
func TestLinuxProcessWatchMonitorFailureBreaksContinuity(t *testing.T) {
	app, m, f := setupProcessMonitor(t, true)
	f.advance(2)
	evalProcessMonitor(t, m)
	if processMonitorState(t, app, f).Progress[0].FailureCount != 1 {
		t.Fatal("missing first failure")
	}
	oldEpoch := m.epoch
	f.err = errors.New("source read unavailable")
	if e := m.evaluate(context.Background()); !errors.Is(e, f.err) || m.deviceEpochs[f.input.DeviceID] != "" {
		t.Fatal("failed pass retained epoch", e)
	}
	f.err = nil
	f.advance(3)
	evalProcessMonitor(t, m)
	s := processMonitorState(t, app, f)
	if s.Epoch == oldEpoch || s.Epoch != m.deviceEpochs[f.input.DeviceID] || s.Progress[0].FailureCount != 0 || len(s.Incidents) != 0 || s.SeenSequence != 3 {
		t.Fatal("recovery bridged outage", s)
	}
	f.advance(4)
	evalProcessMonitor(t, m)
	if len(processMonitorState(t, app, f).Incidents) != 0 {
		t.Fatal("incident opened before two post-recovery generations")
	}
	f.advance(5)
	evalProcessMonitor(t, m)
	if len(processMonitorState(t, app, f).Incidents) != 1 {
		t.Fatal("fresh generations did not resume monitoring")
	}
}
func TestLinuxProcessWatchMonitorRestartConsumesExistingGeneration(t *testing.T) {
	app, m, f := setupProcessMonitor(t, true)
	f.advance(2)
	evalProcessMonitor(t, m)
	next, e := newLinuxProcessWatchMonitor(app.store, f)
	if e != nil {
		t.Fatal(e)
	}
	if next.epoch == m.epoch {
		t.Fatal("restart reused epoch")
	}
	evalProcessMonitor(t, next)
	s := processMonitorState(t, app, f)
	if s.Progress[0].FailureCount != 0 || s.SeenSequence != 2 || len(s.Incidents) != 0 {
		t.Fatal("restart credited existing generation", s)
	}
	f.advance(3)
	evalProcessMonitor(t, next)
	if len(processMonitorState(t, app, f).Incidents) != 0 {
		t.Fatal("restart bridged old streak")
	}
	f.advance(4)
	evalProcessMonitor(t, next)
	if len(processMonitorState(t, app, f).Incidents) != 1 {
		t.Fatal("new continuity did not resume")
	}
}
func TestLinuxProcessWatchSchedulerRunsDespiteHealthFailure(t *testing.T) {
	for _, failProcess := range []bool{false, true} {
		t.Run(fmt.Sprint(failProcess), func(t *testing.T) {
			app, _, f := setupProcessMonitor(t, true)
			f.advance(2)
			healthErr := errors.New("linux health source failed")
			h := &observedHealthSource{at: f.now, err: healthErr}
			app.health = &healthMonitor{store: app.store, source: h}
			var processErr error
			if failProcess {
				processErr = errors.New("process source failed")
				f.err = processErr
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			observed := 0
			warnings := 0
			e := app.RunHealthMonitorObserved(ctx, func() { warnings++ }, func(_ time.Time, e error) {
				observed++
				if f.reads != 1 || !errors.Is(e, healthErr) || processErr != nil && !errors.Is(e, processErr) {
					t.Error("scheduler skipped process source or lost errors", e, f.reads)
				}
				cancel()
			})
			if e != nil || observed != 1 || warnings != 1 {
				t.Fatal("scheduler did not stop cleanly", e, observed, warnings)
			}
			if !failProcess && processMonitorState(t, app, f).Progress[0].FailureCount != 1 {
				t.Fatal("health failure blocked process evaluation")
			}
		})
	}
}
func TestLinuxProcessWatchSchedulerCancellationStopsBeforeProcessRead(t *testing.T) {
	app, _, f := setupProcessMonitor(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := &observedHealthSource{at: f.now, onRead: cancel}
	app.health = &healthMonitor{store: app.store, source: h}
	if e := app.RunHealthMonitorObserved(ctx, nil, func(time.Time, error) { t.Error("canceled evaluation observed") }); e != nil {
		t.Fatal(e)
	}
	if f.reads != 0 {
		t.Fatal("scheduler read process source after shutdown")
	}
}

func TestLinuxProcessWatchMonitorDisabledLedgerNoSourceReads(t *testing.T) {
	app, m, f := setupProcessMonitor(t, true)
	e := f.WithLinuxProcessWatch(context.Background(), f.input.DeviceID, nil, m.epoch, func(in linuxprocesswatch.Input, guard func(time.Time) error) error {
		r := linuxprocesswatch.ConfigureRequest{ExpectedRevision: 1, RequestID: fmt.Sprintf("processrequest_%032x", 2), SourceToken: in.SourceToken}
		_, _, e := app.store.UpdateLinuxProcessWatches(context.Background(), in, &r, nil, false, f.Now, guard)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	before := processMonitorState(t, app, f)
	f.reads = 0
	f.err = errors.New("disabled source must not be read")
	f.advance(2)
	evalProcessMonitor(t, m)
	s := processMonitorState(t, app, f)
	if f.reads != 0 || s.Policy.Enabled || s.Revision != before.Revision || s.ClockFloor.Before(before.ClockFloor) || len(s.Progress) != 0 {
		t.Fatal("disabled monitor read source or changed policy", f.reads, s)
	}
}

func TestLinuxProcessWatchMonitorOneFailedDeviceDoesNotStarveAnother(t *testing.T) {
	app, m, f := setupProcessMonitor(t, true)
	failed := "agent_" + strings.Repeat("c", 32)
	e := f.WithLinuxProcessWatch(context.Background(), failed, []string{"daemon"}, m.epoch, func(in linuxprocesswatch.Input, guard func(time.Time) error) error {
		r := linuxprocesswatch.ConfigureRequest{RequestID: fmt.Sprintf("processrequest_%032x", 1), SourceToken: in.SourceToken, Enabled: true, Names: []string{"daemon"}, ConsecutiveFailures: 2, RetentionAcknowledged: true}
		_, _, e := app.store.UpdateLinuxProcessWatches(context.Background(), in, &r, nil, false, f.Now, guard)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	f.deviceErrors = map[string]error{failed: errors.New("revoked or unavailable source")}
	for seq := 2; seq <= 3; seq++ {
		f.advance(seq)
		if e = m.evaluate(context.Background()); e == nil {
			t.Fatal("failed device omitted")
		}
	}
	if s := processMonitorState(t, app, f); len(s.Incidents) != 1 || s.Incidents[0].State != "open" {
		t.Fatal("unrelated failure starved healthy device", s)
	}
	f.deviceErrors = nil
	f.advance(4)
	evalProcessMonitor(t, m)
	s, e := app.store.LinuxProcessWatchState(context.Background(), failed)
	if e != nil || len(s.Incidents) != 0 || s.Progress[0].FailureCount != 0 {
		t.Fatal("failed device bridged unavailable period", s, e)
	}
	for seq := 5; seq <= 6; seq++ {
		f.advance(seq)
		evalProcessMonitor(t, m)
	}
	s, e = app.store.LinuxProcessWatchState(context.Background(), failed)
	if e != nil || len(s.Incidents) != 1 {
		t.Fatal("failed device did not resume independently", s, e)
	}
}

func processWatchThreeDevices(t *testing.T) (*Server, *linuxProcessWatchMonitor, *monitorProcessSource, []string) {
	t.Helper()
	app, m, f := setupProcessMonitor(t, true)
	ids := []string{f.input.DeviceID, "agent_" + strings.Repeat("b", 32), "agent_" + strings.Repeat("c", 32)}
	for _, id := range ids[1:] {
		if e := f.WithLinuxProcessWatch(t.Context(), id, []string{"daemon"}, m.epoch, func(in linuxprocesswatch.Input, guard func(time.Time) error) error {
			r := linuxprocesswatch.ConfigureRequest{RequestID: fmt.Sprintf("processrequest_%032x", 1), SourceToken: in.SourceToken, Enabled: true, Names: []string{"daemon"}, ConsecutiveFailures: 2, RetentionAcknowledged: true}
			_, _, e := app.store.UpdateLinuxProcessWatches(t.Context(), in, &r, nil, false, f.Now, guard)
			return e
		}); e != nil {
			t.Fatal(e)
		}
	}
	return app, m, f, ids
}

func TestLinuxProcessWatchMonitorReservesTimeForHealthyLateDevice(t *testing.T) {
	app, m, f, ids := processWatchThreeDevices(t)
	var visited []string
	f.onDeviceRead = func(ctx context.Context, id string) error {
		visited = append(visited, id)
		if id == ids[2] {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}
	epoch := m.epoch
	for i, want := range [][]string{ids, {ids[1], ids[2], ids[0]}} {
		visited = nil
		f.advance(i + 2)
		if e := m.evaluatePass(t.Context(), 1500*time.Millisecond); !errors.Is(e, context.DeadlineExceeded) {
			t.Fatalf("expected device timeouts, got %v", e)
		}
		if !slices.Equal(visited, want) {
			t.Fatalf("pass %d: evaluated %v, want %v", i+1, visited, want)
		}
		if m.epoch != epoch {
			t.Fatal("device timeout reset all epochs")
		}
		for _, id := range ids[:2] {
			if ep, marked := m.deviceEpochs[id]; !marked || ep != "" {
				t.Fatal("timed-out device retained continuity")
			}
		}
		s, e := app.store.LinuxProcessWatchState(t.Context(), ids[2])
		if e != nil || s.Epoch != epoch || len(s.Incidents) != i ||
			i == 0 && s.Progress[0].FailureCount != 1 ||
			i == 1 && (s.Incidents[0].State != "open" || s.Incidents[0].Opening.Samples != 2) {
			t.Fatalf("healthy device lost its consecutive evidence: %+v, %v", s, e)
		}
	}
}

func TestLinuxProcessWatchMonitorResumesAtFirstUnvisitedDevice(t *testing.T) {
	app, m, f, ids := processWatchThreeDevices(t)
	const budget = 1200 * time.Millisecond
	epoch := m.epoch
	f.advance(2)
	f.onDeviceRead = func(ctx context.Context, id string) error {
		if id == ids[1] {
			// A synthetic dependency returning late exercises pass exhaustion
			// rather than cooperative per-device cancellation.
			time.Sleep(budget)
			return ctx.Err()
		}
		return nil
	}
	if e := m.evaluatePass(t.Context(), budget); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("missing pass deadline", e)
	}
	if ep, marked := m.deviceEpochs[ids[2]]; !marked || ep != "" || m.nextDevice != ids[2] {
		t.Fatal("unvisited device retained continuity or lost its next turn")
	}
	if _, disturbed := m.deviceEpochs[ids[0]]; disturbed || m.epoch != epoch {
		t.Fatal("pass exhaustion discarded successful evidence")
	}
	var visited []string
	f.onDeviceRead = func(_ context.Context, id string) error {
		visited = append(visited, id)
		return nil
	}
	f.advance(3)
	evalProcessMonitor(t, m)
	if !slices.Equal(visited, []string{ids[2], ids[0], ids[1]}) {
		t.Fatal("did not resume at the first unvisited device", visited)
	}
	for i, id := range ids {
		s, e := app.store.LinuxProcessWatchState(t.Context(), id)
		if e != nil {
			t.Fatal(e)
		}
		if i == 0 && (s.Epoch != epoch || len(s.Incidents) != 1) ||
			i > 0 && (s.Epoch == epoch || s.Progress[0].FailureCount != 0 || len(s.Incidents) != 0) {
			t.Fatal("pass exhaustion bridged unseen evidence or reset good evidence", s)
		}
	}
}

func TestLinuxProcessWatchMonitorShutdownAndSharedStoreFailureInvalidateAll(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop bool
		want error
	}{
		{"shutdown", true, context.Canceled},
		{"operator store", false, store.ErrLinuxProcessWatchUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, m, f, ids := processWatchThreeDevices(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var visited []string
			f.advance(2)
			f.onDeviceRead = func(_ context.Context, id string) error {
				visited = append(visited, id)
				if id != ids[1] {
					return nil
				}
				if tc.stop {
					cancel()
				}
				return tc.want
			}
			if e := m.evaluate(ctx); !errors.Is(e, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, e)
			}
			if m.epoch != "" || len(m.deviceEpochs) != 0 || !slices.Equal(visited, ids[:2]) {
				t.Fatal("global cancellation/failure retained continuity or admitted another read", visited)
			}
		})
	}
}

type processWatchRetentionFixture struct {
	*store.Store
	slow    string
	visited []string
}

func (s *processWatchRetentionFixture) PruneLinuxProcessWatchHistory(ctx context.Context, id string, clock func() time.Time) error {
	s.visited = append(s.visited, id)
	if id == s.slow {
		<-ctx.Done()
		return ctx.Err()
	}
	return s.Store.PruneLinuxProcessWatchHistory(ctx, id, clock)
}

func TestLinuxProcessWatchMonitorRetentionResumesAfterSlowLedger(t *testing.T) {
	app, m, f, ids := processWatchThreeDevices(t)
	for seq := 2; seq <= 3; seq++ {
		f.advance(seq)
		evalProcessMonitor(t, m)
	}
	// Disable a used ledger. Its now-terminal history must still expire.
	terminalID := ids[1]
	if e := f.WithLinuxProcessWatch(t.Context(), terminalID, nil, m.epoch, func(in linuxprocesswatch.Input, guard func(time.Time) error) error {
		r := linuxprocesswatch.ConfigureRequest{ExpectedRevision: 1, RequestID: fmt.Sprintf("processrequest_%032x", 2), SourceToken: in.SourceToken}
		_, _, e := app.store.UpdateLinuxProcessWatches(t.Context(), in, &r, nil, false, f.Now, guard)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	before, e := app.store.LinuxProcessWatchState(t.Context(), terminalID)
	if e != nil || before.Policy.Enabled || len(before.Incidents) != 1 || before.Incidents[0].State != "monitoring_stopped" {
		t.Fatal("terminal history fixture", before, e)
	}
	f.now = f.now.Add(linuxprocesswatch.Retention + time.Second)
	f.reads = 0
	f.err = errors.New("retained history must not depend on device source")
	st := &processWatchRetentionFixture{Store: app.store, slow: ids[0]}
	m.store = st
	for _, want := range [][]string{ids[:1], {ids[1], ids[2], ids[0]}} {
		st.visited = nil
		if e := m.evaluatePass(t.Context(), 500*time.Millisecond); !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal("expected interrupted retention pass", e)
		}
		if !slices.Equal(st.visited, want) || f.reads != 0 || m.epoch != "" {
			t.Fatal("interrupted retention starved later ledgers or admitted source reads", st.visited, f.reads)
		}
	}
	after, e := app.store.LinuxProcessWatchState(t.Context(), terminalID)
	if e != nil || len(after.Incidents) != 0 || after.EarlierOmitted != 1 || after.Revision != before.Revision || after.Epoch != before.Epoch || after.SeenSequence != before.SeenSequence {
		t.Fatal("retention did not expire terminal history or credited new evidence", after, e)
	}
	open, e := app.store.LinuxProcessWatchState(t.Context(), ids[2])
	if e != nil || len(open.Incidents) != 1 || open.Incidents[0].State != "open" || !open.ClockFloor.Equal(f.now) {
		t.Fatal("retention did not advance or changed the unresolved incident", open, e)
	}
}

func TestLinuxProcessWatchMonitorRetentionIndependentOfUnavailableSource(t *testing.T) {
	app, m, f := setupProcessMonitor(t, true)
	for seq := 2; seq <= 3; seq++ {
		f.advance(seq)
		evalProcessMonitor(t, m)
	}
	s := processMonitorState(t, app, f)
	stoppedAt := f.now
	// An explicit same-scope policy replacement ends the first incident, then
	// two later source generations open a separate still-unresolved incident.
	e := f.WithLinuxProcessWatch(context.Background(), f.input.DeviceID, []string{"daemon"}, m.epoch, func(in linuxprocesswatch.Input, guard func(time.Time) error) error {
		r := linuxprocesswatch.ConfigureRequest{ExpectedRevision: s.Revision, RequestID: fmt.Sprintf("processrequest_%032x", 2), SourceToken: in.SourceToken, Enabled: true, Names: []string{"daemon"}, ConsecutiveFailures: 2, RetentionAcknowledged: true}
		_, _, e := app.store.UpdateLinuxProcessWatches(context.Background(), in, &r, nil, false, f.Now, guard)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	for seq := 4; seq <= 5; seq++ {
		f.advance(seq)
		evalProcessMonitor(t, m)
	}
	before := processMonitorState(t, app, f)
	if len(before.Incidents) != 2 || before.Incidents[0].State != "monitoring_stopped" || before.Incidents[1].State != "open" {
		t.Fatal("fixture", before)
	}
	f.now = stoppedAt.Add(linuxprocesswatch.Retention + time.Second)
	f.err = errors.New("revoked/expired source cannot grant a lease")
	if e = m.evaluate(context.Background()); !errors.Is(e, f.err) {
		t.Fatal(e)
	}
	after := processMonitorState(t, app, f)
	if len(after.Incidents) != 1 || after.Incidents[0].ID != before.Incidents[1].ID || after.Incidents[0].State != "open" || after.EarlierOmitted != 1 || after.Revision != before.Revision || after.Policy.Enabled != before.Policy.Enabled {
		t.Fatal("source outage retained terminal history or changed live policy", after)
	}
	if !after.ClockFloor.Equal(f.now) {
		t.Fatal("retention clock not persisted")
	}
}
