//go:build windows

// windows-account-updates reads Windows Update metadata in the foreground
// account and sends one report to an explicitly approved HTTPS receiver.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"localrmm/internal/windowsaccountupdates"
	"localrmm/internal/windowsconsole"
	"localrmm/internal/windowsupdates"
)

const workerFlag = "--capture-local-wua"

var errCapture = errors.New("local Windows Update capture failed")

func main() {
	if len(os.Args) == 2 && os.Args[1] == workerFlag {
		if runWorker() != nil {
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runWorker() error {
	kind, err := windows.GetFileType(windows.Handle(os.Stdout.Fd()))
	if err != nil || kind != windows.FILE_TYPE_PIPE || windowsupdates.VerifyForegroundAccount() != nil {
		return errCapture
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Millisecond)
	history, err := windowsupdates.CaptureForegroundHistory(ctx, at)
	if err != nil {
		return errCapture
	}
	cache, err := windowsupdates.CaptureForegroundCache(ctx)
	if err != nil {
		return errCapture
	}
	report := windowsaccountupdates.Report{SchemaVersion: windowsaccountupdates.SchemaVersion, CollectedAt: at, History: history, Cache: cache}
	if report.Validate() != nil {
		return errCapture
	}
	encoded, err := json.Marshal(report)
	if err != nil || len(encoded) > windowsaccountupdates.MaxReportBytes {
		return errCapture
	}
	_, err = os.Stdout.Write(encoded)
	return err
}

type captureBuffer struct{ data bytes.Buffer }

func (b *captureBuffer) Write(p []byte) (int, error) {
	if len(p) > windowsaccountupdates.MaxReportBytes-b.data.Len() {
		return 0, errCapture
	}
	return b.data.Write(p)
}

func capture(ctx context.Context) ([]byte, windowsaccountupdates.Report, error) {
	image, err := os.Executable()
	if err != nil || !filepath.IsAbs(image) {
		return nil, windowsaccountupdates.Report{}, errCapture
	}
	root, err := windows.GetWindowsDirectory()
	if err != nil || !filepath.IsAbs(root) {
		return nil, windowsaccountupdates.Report{}, errCapture
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, image, workerFlag)
	cmd.WaitDelay = 100 * time.Millisecond
	cmd.Dir = filepath.Dir(image)
	cmd.Env = []string{"SystemRoot=" + root, "WINDIR=" + root}
	var body captureBuffer
	cmd.Stdout = &body
	if cmd.Run() != nil {
		return nil, windowsaccountupdates.Report{}, errCapture
	}
	data := body.data.Bytes()
	report, err := windowsaccountupdates.DecodeReport(data)
	return data, report, err
}

func run() error {
	flags := flag.NewFlagSet("windows-account-updates", flag.ContinueOnError)
	origin := flags.String("manager-origin", "", "approved HTTPS dashboard origin")
	caFile := flags.String("server-ca", "", "approved server root CA certificate (DER or PEM)")
	if flags.Parse(os.Args[1:]) != nil || flags.NArg() != 0 {
		return errors.New("expected an approved HTTPS manager and server CA")
	}
	endpoint, err := managerEndpoint(*origin)
	if err != nil {
		return err
	}
	var mode uint32
	if windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &mode) != nil || windows.GetConsoleMode(windows.Handle(os.Stdout.Fd()), &mode) != nil || windowsupdates.VerifyForegroundAccount() != nil {
		return errors.New("start from the normal Windows account in an interactive console")
	}
	roots, err := readCA(*caFile)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, "Destination:", *origin)
	fmt.Fprintln(os.Stdout, "Reads up to 64 retained update events and 64 offline cache entries. Includes update identifiers, titles and result metadata.")
	fmt.Fprintln(os.Stdout, "Copy the one-time code in the Windows browser. Type PASTE to read and send the report with that code, READ to enter it privately, or Enter to cancel.")
	line, err := bufio.NewReaderSize(os.Stdin, 16).ReadSlice('\n')
	if err != nil {
		return errors.New("collection cancelled")
	}
	choice := strings.TrimRight(string(line), "\r\n")
	var secret []byte
	switch choice {
	case "PASTE":
		secret, err = copiedUploadCode()
		if err != nil {
			return err
		}
	case "READ":
	default:
		return errors.New("collection cancelled")
	}
	defer func() { clear(secret) }()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	body, report, err := capture(ctx)
	if err != nil {
		return errCapture
	}
	if (report.History.Quality == "denied" || report.History.Quality == "unavailable") && (report.Cache.Quality == "denied" || report.Cache.Quality == "unavailable") {
		return errors.New("neither Windows Update source produced a report")
	}
	fmt.Fprintf(os.Stdout, "Ready: %d history rows, %d cached update rows.\n", len(report.History.Rows), len(report.Cache.Rows))
	if choice == "READ" {
		entry, stop := context.WithTimeout(ctx, time.Minute)
		defer stop()
		secret, err = windowsconsole.ReadInvitation(entry, func() error {
			_, err := fmt.Fprintln(os.Stdout, "Enter the one-time dashboard upload code. Input is hidden.")
			return err
		})
		if err != nil {
			return fmt.Errorf("upload code unavailable or invalid (%s)", windowsconsole.Diagnostic(err))
		}
	}
	if err := submit(ctx, endpoint, roots, secret, body); err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, "Report accepted. Refresh Updates in Tracebolt.")
	return nil
}

func managerEndpoint(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || origin != "https://"+u.Host || strings.ContainsAny(origin, "\\%\r\n\t") {
		return "", errors.New("a canonical HTTPS manager origin is required")
	}
	return origin + "/api/windows-account-updates/submit", nil
}

func readCA(path string) (*x509.CertPool, error) {
	invalid := errors.New("approved server root certificate is missing or invalid")
	f, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	const max = 32 << 10
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(b) > max {
		return nil, invalid
	}
	if decoded, rest := pem.Decode(b); decoded != nil {
		if decoded.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, invalid
		}
		b = decoded.Bytes
	}
	root, err := x509.ParseCertificate(b)
	if err != nil || !root.IsCA || root.CheckSignatureFrom(root) != nil {
		return nil, invalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return roots, nil
}

func submit(ctx context.Context, endpoint string, roots *x509.CertPool, secret, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid HTTPS report destination")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(secret))
	defer req.Header.Del("Authorization")
	req.GetBody = nil
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("HTTPS submission outcome uncertain. Check the dashboard before creating another report")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("manager rejected the report (HTTP %d)", resp.StatusCode)
	}
	return nil
}
