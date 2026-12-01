//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"localrmm/internal/lanstore"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestManagerRequestDrainSharedAdmissionAndPanic(t *testing.T) {
	drain := newManagerRequestDrain()
	started := make(chan struct{}, 2)
	operatorEnd, agentEnd := make(chan struct{}), make(chan struct{})
	var operatorOnce, agentOnce sync.Once
	releaseOperator := func() { operatorOnce.Do(func() { close(operatorEnd) }) }
	releaseAgent := func() { agentOnce.Do(func() { close(agentEnd) }) }
	defer releaseOperator()
	defer releaseAgent()
	var completed sync.WaitGroup
	for _, end := range []chan struct{}{operatorEnd, agentEnd} {
		end := end
		handler := drain.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { started <- struct{}{}; <-end }))
		completed.Add(1)
		go func() {
			defer completed.Done()
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("synthetic request did not start")
		}
	}
	drain.Stop()
	drain.Stop()
	late := httptest.NewRecorder()
	drain.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("late handler admitted") })).ServeHTTP(late, httptest.NewRequest(http.MethodPost, "/", nil))
	if late.Code != http.StatusServiceUnavailable || late.Header().Get("Cache-Control") != "no-store" || drain.Drained() {
		t.Fatal("drain admission/active truth incorrect")
	}
	closed := make(chan struct{})
	if err := drain.CloseAfterDrain(func() error { close(closed); return nil }); !errors.Is(err, errManagerHTTPDrainIncomplete) {
		t.Fatal("deferred cleanup was reported as clean", err)
	}
	releaseOperator()
	select {
	case <-closed:
		t.Fatal("state closed while endpoint handler still owned it")
	default:
	}
	releaseAgent()
	completed.Wait()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("completed handlers did not release state")
	}
	// A panic still relinquishes handler ownership; the gate never swallows it.
	panicking := newManagerRequestDrain()
	func() {
		defer func() {
			if recover() == nil {
				t.Error("handler panic was swallowed")
			}
		}()
		panicking.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("synthetic handler panic") })).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	panicking.Stop()
	if !panicking.Drained() {
		t.Fatal("panic retained an active handler")
	}
}

func TestManagerRequestDrainPairingTimeoutRetainsLeaseWithoutBlockingRun(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	lease, err := lanstore.AcquireManagerWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	drain := newManagerRequestDrain()
	started := make(chan struct{})
	blocked := make(chan struct{})
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(blocked) }) }
	defer unblock()
	lastWrite := make(chan struct{})
	// This inert listener represents the optional pairing server. It never
	// binds the product socket or performs any enrollment operation.
	pairing := httptest.NewServer(drain.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		// Deliberately ignore connection/context cancellation, as a slow local
		// settings commit could. No cleanup may race the remaining owned work.
		<-blocked
		close(lastWrite)
		_, _ = io.WriteString(w, "synthetic completion")
	})))
	defer pairing.Close()
	operator := httptest.NewServer(drain.Wrap(http.NotFoundHandler()))
	defer operator.Close()
	agent := httptest.NewServer(drain.Wrap(http.NotFoundHandler()))
	defer agent.Close()
	// Unblock owned work before httptest.Close even on an assertion failure.
	defer unblock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clientDone := make(chan error, 1)
	go func() {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, pairing.URL, nil)
		response, err := http.DefaultClient.Do(request)
		if err == nil {
			_ = response.Body.Close()
		}
		clientDone <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("synthetic loopback request did not start")
	}
	begin := time.Now()
	if err := stopManagerHTTP(drain, 20*time.Millisecond, operator.Config, agent.Config, pairing.Config); err != errManagerHTTPDrainIncomplete {
		t.Fatal("unfinished handler was reported as a clean shutdown", err)
	}
	if time.Since(begin) > 2*time.Second {
		t.Fatal("shutdown added an unbounded handler join")
	}
	cleaned := make(chan struct{})
	if err := drain.CloseAfterDrain(func() error {
		select {
		case <-lastWrite:
		default:
			t.Error("state cleanup preceded final handler work")
		}
		_ = lease.Close()
		close(cleaned)
		return nil
	}); !errors.Is(err, errManagerHTTPDrainIncomplete) {
		t.Fatal("deferred cleanup was reported as clean", err)
	}
	if err := drain.CloseAfterDrain(func() error { t.Error("cleanup scheduled more than once"); return nil }); !errors.Is(err, errManagerHTTPDrainIncomplete) {
		t.Fatal("deferred cleanup result was lost", err)
	}
	if other, err := lanstore.AcquireManagerWriter(dir); err != lanstore.ErrManagerWriterBusy || other != nil {
		if other != nil {
			_ = other.Close()
		}
		t.Fatal("timed-out handler lost its writer ownership")
	}
	select {
	case err := <-clientDone:
		if err == nil || ctx.Err() != nil {
			t.Fatal("timed-out connection was not terminated while its handler was still active", err)
		}
	case <-ctx.Done():
		t.Fatal("forced connection close did not settle client")
	}
	unblock()
	select {
	case <-cleaned:
	case <-ctx.Done():
		t.Fatal("handler completion did not finish deferred cleanup")
	}
	other, err := lanstore.AcquireManagerWriter(dir)
	if err != nil {
		t.Fatal("completed cleanup retained ownership")
	}
	_ = other.Close()
}

func TestManagerRequestDrainGracefullyStopsAllListenersConcurrently(t *testing.T) {
	drain := newManagerRequestDrain()
	started, shuttingDown := make(chan struct{}, 2), make(chan struct{}, 3)
	blocked := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(blocked) }) }
	defer release()
	inFlight := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-blocked
		_, _ = io.WriteString(w, "synthetic completion")
	})
	fixture := func(handler http.Handler) *httptest.Server {
		s := httptest.NewServer(drain.Wrap(handler))
		t.Cleanup(s.Close)
		s.Config.RegisterOnShutdown(func() { shuttingDown <- struct{}{} })
		return s
	}
	operator, agent, pairing := fixture(inFlight), fixture(http.NotFoundHandler()), fixture(inFlight)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	responses := make(chan error, 2)
	for _, target := range []*httptest.Server{operator, pairing} {
		go func() {
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
			if err != nil {
				responses <- err
				return
			}
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				responses <- err
				return
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err == nil && (response.StatusCode != http.StatusOK || string(body) != "synthetic completion") {
				err = errors.New("admitted request did not complete successfully")
			}
			responses <- err
		}()
	}
	for range 2 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("inert request did not start")
		}
	}
	stopped := make(chan error, 1)
	go func() {
		stopped <- stopManagerHTTP(drain, 5*time.Second, operator.Config, agent.Config, pairing.Config)
	}()
	for range 3 {
		select {
		case <-shuttingDown:
		case err := <-stopped:
			t.Fatal("shutdown completed before all listeners began draining", err)
		case <-ctx.Done():
			t.Fatal("not all listeners began shutdown while requests remained active")
		}
	}
	release()
	select {
	case err := <-stopped:
		if err != nil || !drain.Drained() {
			t.Fatal("graceful shutdown did not finish cleanly", err)
		}
	case <-ctx.Done():
		t.Fatal("shutdown did not complete after releasing handlers")
	}
	for range 2 {
		select {
		case err := <-responses:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("graceful shutdown did not settle client")
		}
	}
}

func TestManagerRequestDrainCleanStopCleansSynchronously(t *testing.T) {
	drain := newManagerRequestDrain()
	operator, agent := &http.Server{}, &http.Server{}
	if err := stopManagerHTTP(drain, time.Second, operator, agent); err != nil {
		t.Fatal(err)
	}
	closed := false
	if err := drain.CloseAfterDrain(func() error { closed = true; return nil }); err != nil || !closed {
		t.Fatal("fully drained state was not closed synchronously", err)
	}
}

func TestManagerRequestDrainPropagatesSettlementError(t *testing.T) {
	drain := newManagerRequestDrain()
	want := errors.New("synthetic settlement error")
	if got := drain.CloseAfterDrain(func() error { return want }); !errors.Is(got, want) {
		t.Fatal("clean HTTP drain hid state close failure", got)
	}
	if got := drain.CloseAfterDrain(func() error { t.Fatal("retried state close"); return nil }); !errors.Is(got, want) {
		t.Fatal("lost first state close outcome", got)
	}
}
