package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestManagerListenerFailureCancelsWorkersBeforeHTTPDrain(t *testing.T) {
	serveErr := errors.New("fixture listener stopped unexpectedly")
	workerCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	results := make(chan error, 1)
	results <- serveErr
	gate := newManagerRequestDrain()
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	started, finished := make(chan struct{}), make(chan struct{})
	handler := gate.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(started)
		<-release
	}))
	go func() {
		defer close(finished)
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	<-started

	got := awaitManagerShutdown(context.Background(), results, gate, cancel, func() error {
		if workerCtx.Err() != context.Canceled {
			t.Error("worker context still live at start of HTTP drain")
		}
		if gate.Drained() {
			t.Error("admitted handler has not finished")
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
		if recorder.Code != http.StatusServiceUnavailable {
			t.Errorf("shutdown admitted a new request: HTTP %d", recorder.Code)
		}
		return errManagerHTTPDrainIncomplete
	})
	if !errors.Is(got, serveErr) || !errors.Is(got, errManagerHTTPDrainIncomplete) {
		t.Errorf("shutdown erases a failure: %v", got)
	}
	close(release)
	<-finished
	if !gate.Drained() {
		t.Error("request gate did not settle once admitted handler returned")
	}
}

func TestManagerShutdownKeepsNormalExitSemantics(t *testing.T) {
	for _, viaContext := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		results := make(chan error, 1)
		if viaContext {
			cancel()
		} else {
			results <- http.ErrServerClosed
		}
		workerCtx, cancelWorkers := context.WithCancel(context.Background())
		gate := newManagerRequestDrain()
		err := awaitManagerShutdown(ctx, results, gate, cancelWorkers, func() error {
			if workerCtx.Err() != context.Canceled || !gate.Drained() {
				t.Fatal("drain began before shutdown was signaled")
			}
			return nil
		})
		cancel()
		if err != nil {
			t.Errorf("routine shutdown returned error: %v", err)
		}
	}
}
