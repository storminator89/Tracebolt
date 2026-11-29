package enrollmentclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"localrmm/internal/enrollmentcrypto"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"time"
)

var localContainerName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")

// RunLocalPairing uses local Docker authority to prove the key to the manager.
// Neither browser credentials nor an invitation are needed by the native agent.
func RunLocalPairing(ctx context.Context, container string, managedMetadataAcknowledged bool, opts Options) (Result, error) {
	if runtime.GOOS != "linux" || !localContainerName.MatchString(container) ||
		!opts.InsecureHTTPAcknowledged || !filepath.IsAbs(opts.StateDirectory) || filepath.Clean(opts.StateDirectory) != opts.StateDirectory {
		return Result{}, ErrBootstrap
	}
	transport := dockerPairingTransport{container}
	// The ID is a public namespace for resuming the same state directory.
	// Authority comes from the local Docker connection and key possession.
	digest := sha256.Sum256([]byte("Tracebolt local pairing directory v1\x00" + opts.StateDirectory))
	id := "invite_" + hex.EncodeToString(digest[:16])
	raw, _ := json.Marshal(map[string]string{"invitationId": id})
	req, err := http.NewRequestWithContext(ctx, "POST", "http://tracebolt-local/v2/enrollment/self-bootstrap", bytes.NewReader(raw))
	if err != nil {
		return Result{}, ErrBootstrap
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := transport.RoundTrip(req)
	if err != nil {
		return Result{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxJSON+1))
	var bootstrap Bootstrap
	if err != nil || res.StatusCode != 200 || len(body) > maxJSON || strictJSON(body, &bootstrap) != nil ||
		bootstrap.SchemaVersion != LocalPairingBootstrapVersion || bootstrap.InvitationID != id {
		return Result{}, ErrBootstrap
	}
	expectedProfile := enrollmentcrypto.CollectionProfile
	if managedMetadataAcknowledged {
		expectedProfile = enrollmentcrypto.CollectionProfileComplete
	}
	if bootstrap.CollectionProfile != expectedProfile {
		return Result{}, ErrBootstrap
	}
	opts.localPairingTransport = transport
	return Run(ctx, bootstrap, opts)
}

type dockerPairingTransport struct{ container string }

func (t dockerPairingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(req.Context(), 20*time.Second)
	defer cancel()
	local := req.Clone(ctx)
	local.Host = "tracebolt-local"
	local.Close = true
	var wire bytes.Buffer
	if err := local.Write(&wire); err != nil {
		return nil, ErrTransport
	}
	defer clear(wire.Bytes())
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", "--host", "unix:///var/run/docker.sock", "exec", "-i", t.container, "/tracebolt/manager", "--local-pairing-proxy")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.Stdin = &wire
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, ErrTransport
	}
	const maxWire = 128 << 10
	data, err := io.ReadAll(io.LimitReader(stdout, maxWire+1))
	if err != nil || len(data) > maxWire {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, ErrTransport
	}
	if cmd.Wait() != nil {
		return nil, ErrTransport
	}
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), local)
	if err != nil {
		return nil, ErrTransport
	}
	return response, nil
}
