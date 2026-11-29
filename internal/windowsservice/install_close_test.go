package windowsservice

import (
	"context"
	"errors"
	"testing"
)

type installCloseBackend struct {
	*fakeBackend
	closeErr error
}
type installCloseService struct {
	*fakeService
	closeErr error
}

func (b *installCloseBackend) Create(c Configuration) (service, error) {
	_, err := b.fakeBackend.Create(c)
	return &installCloseService{b.s, b.closeErr}, err
}
func (s *installCloseService) Close() error {
	_ = s.fakeService.Close()
	return s.closeErr
}

// Mock only. A successful CreateService call persists its object independently
// of CloseServiceHandle. A cleanup error is not proof of a completed handoff.
func TestInstallRetainsIncompleteEvidenceOnHandleFailure(t *testing.T) {
	for _, staged := range []bool{false, true} {
		for _, createFailed := range []bool{false, true} {
			b := &installCloseBackend{fakeBackend: fixtureBackend(t), closeErr: errors.New("fixture handle close")}
			p, err := plan(context.Background(), b)
			if err != nil {
				t.Fatal(err)
			}
			version := 1
			if staged {
				p.Configuration.StartType = 4
				version = 2
			}
			if createFailed {
				b.createErr = errors.New("fixture configuration incomplete")
			}
			r, err := installMode(context.Background(), b, p, staged)
			if !errors.Is(err, b.closeErr) || (createFailed && !errors.Is(err, b.createErr)) || r.Complete || r.Version != version || r.InstallationID != p.InstallationID || r.ExecutableSHA256 != p.ExecutableSHA256 || r.ConfigurationSHA256 != digestConfig(p.Configuration) {
				t.Fatalf("lost incomplete receipt/cause: staged=%v createFailed=%v err=%v", staged, createFailed, err)
			}
			if (r.ServiceSID == fixtureSID) != !createFailed || b.created != 1 || b.s.closes != 1 || b.s.starts+b.s.stops+b.s.deletes != 0 {
				t.Fatal("cleanup rewrote evidence or replayed an SCM operation")
			}
		}
	}
}
