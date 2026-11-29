package main

import (
	"errors"
	"io"
	"net"
	"os"
	"time"
)

const localPairingSocket = "/data/state/tracebolt-local.sock"
const maxLocalPairingExchange = 128 << 10

func listenLocalPairing() (*net.UnixListener, error) {
	// The manager has already validated the private mode-0700 state directory.
	// ListenUnix refuses an existing path, including a stale socket.
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: localPairingSocket, Net: "unix"})
	if err != nil {
		return nil, errors.New("private pairing socket could not start")
	}
	if err := os.Chmod(localPairingSocket, 0600); err != nil {
		listener.Close()
		return nil, errors.New("private pairing socket could not be protected")
	}
	return listener, nil
}

// The proxy is for an authorized host user invoking docker exec. This path
// never publishes a TCP listener or exposes the Docker socket to the manager.
func proxyLocalPairing(in io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(in, maxLocalPairingExchange+1))
	if err != nil || len(raw) == 0 || len(raw) > maxLocalPairingExchange {
		return errors.New("invalid pairing exchange")
	}
	defer clear(raw)
	conn, err := net.DialTimeout("unix", localPairingSocket, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write(raw); err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(conn, maxLocalPairingExchange+1))
	if err != nil || n > maxLocalPairingExchange {
		return errors.New("invalid pairing response")
	}
	return nil
}
