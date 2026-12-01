package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"
)

var errManagerHTTPDrainIncomplete = errors.New("manager HTTP shutdown is incomplete; state ownership retained until handlers finish or process exits")
var errManagerHTTPShutdownInterrupted = errors.New("manager HTTP shutdown required connection termination")

// Every manager HTTP listener uses the same admission/ownership gate.
// Closing admission and observing zero active handlers share one mutex, so a
// later request cannot race a drain and regain access to closing state.
type managerRequestDrain struct {
	mu          sync.Mutex
	stopping    bool
	active      int
	done        chan struct{}
	cleanupOnce sync.Once
	cleanupErr  error
}

func newManagerRequestDrain() *managerRequestDrain {
	return &managerRequestDrain{done: make(chan struct{})}
}

func (d *managerRequestDrain) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		if d.stopping {
			d.mu.Unlock()
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "manager shutdown in progress", http.StatusServiceUnavailable)
			return
		}
		d.active++
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			d.active--
			if d.stopping && d.active == 0 {
				close(d.done)
			}
			d.mu.Unlock()
		}()
		next.ServeHTTP(w, r)
	})
}

func (d *managerRequestDrain) Stop() {
	d.mu.Lock()
	if !d.stopping {
		d.stopping = true
		if d.active == 0 {
			close(d.done)
		}
	}
	d.mu.Unlock()
}

func (d *managerRequestDrain) Drained() bool {
	select {
	case <-d.done:
		return true
	default:
		return false
	}
}

// Called only after run's worker-join defers. It never blocks the shutdown
// caller indefinitely. An unfinished handler retains all stores and the writer
// lease until it actually returns. The real CLI treats incomplete shutdown as a
// fatal error and exits; process exit terminates handlers and releases OS locks.
// An in-process caller must not treat that error as a clean stop/restart grant.
func (d *managerRequestDrain) CloseAfterDrain(closeState func() error) error {
	d.Stop()
	d.cleanupOnce.Do(func() {
		if d.Drained() {
			d.cleanupErr = closeState()
			return
		}
		// The caller cannot receive a late error after returning; never
		// change the already reported incomplete result to success.
		d.cleanupErr = errManagerHTTPDrainIncomplete
		go func() {
			<-d.done
			if err := closeState(); err != nil {
				log.Print("Tracebolt deferred manager cleanup failed; keep state writers stopped and inspect protected state")
			}
		}()
	})
	return d.cleanupErr
}

// Preserve one total graceful-shutdown budget. Timeout closes all servers'
// connections, but Close is not a handler join. A hung/slow handler
// therefore produces a fixed failure and cannot release ownership prematurely.
func stopManagerHTTP(drain *managerRequestDrain, budget time.Duration, servers ...*http.Server) error {
	drain.Stop()
	shutdown, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	results := make(chan error, len(servers))
	for _, srv := range servers {
		// Stop accepting on every listener and let all admitted requests settle
		// in parallel. One slow server cannot spend another's grace period.
		go func() { results <- srv.Shutdown(shutdown) }()
	}
	interrupted := false
	for range servers {
		if <-results != nil {
			interrupted = true
		}
	}
	if interrupted {
		for _, srv := range servers {
			_ = srv.Close()
		}
	}
	if !drain.Drained() {
		return errManagerHTTPDrainIncomplete
	}
	if interrupted {
		return errManagerHTTPShutdownInterrupted
	}
	return nil
}
