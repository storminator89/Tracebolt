//go:build linux

package packagehelper

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"localrmm/internal/packageplan"
	"localrmm/internal/packageupdate"
)

func TestPostInstallPackageIdentity(t *testing.T) {
	// A binNMU has a different binary and source version; the source name
	// can also differ from the installed binary name.
	const binaryVersion = "1.0-2+b1"
	const status = "Package: sample-bin\nArchitecture: amd64\nStatus: install ok installed\nVersion: " + binaryVersion + "\nSource: sample-source (1.0-2)\nMulti-Arch: same\n"
	p := packageplan.Plan{Packages: []packageplan.Upgrade{{
		Name: "sample-bin", Architecture: "amd64",
		To: packageplan.PackageVersion{Version: binaryVersion, SourcePackage: "sample-source", SourceVersion: "1.0-2", SourceMapping: "source-field", MultiArch: "same"},
	}}}
	for _, tc := range []struct{ name, before, after, outcome, observed string }{
		{"exact", "", "", "verified", binaryVersion},
		{"other source", "sample-source", "other-source", "unknown", ""},
		{"other source version", "(1.0-2)", "(1.0-1)", "unknown", ""},
		{"different Multi-Arch", "Multi-Arch: same", "Multi-Arch: foreign", "unknown", ""},
		{"Multi-Arch defaults to no", "Multi-Arch: same\n", "", "unknown", ""},
		{"wrong architecture", "Architecture: amd64", "Architecture: i386", "unknown", ""},
		{"not installed", "install ok installed", "deinstall ok config-files", "unknown", ""},
		{"other binary version", binaryVersion, "1.0-1+b1", "mismatch", "1.0-1+b1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := status
			if tc.before != "" {
				raw = strings.Replace(raw, tc.before, tc.after, 1)
			}
			s, err := parseStatus([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			row := packageRows(p, &s)[0]
			if row.Outcome != tc.outcome || !row.ValidObservation(packageupdate.NeedsIntervention) {
				t.Fatalf("unexpected receipt: %+v", row)
			}
			if tc.observed == "" {
				if row.ObservedVersion != nil {
					t.Fatalf("unexpected observed version %q", *row.ObservedVersion)
				}
			} else if row.ObservedVersion == nil || *row.ObservedVersion != tc.observed {
				t.Fatalf("expected observed version %q, got %+v", tc.observed, row)
			}
		})
	}
}

func TestPostInstallSourceDriftRequiresIntervention(t *testing.T) {
	f := newFixture(t)
	f.admit()
	f.prepareEvidence()
	f.capture()
	f.approve()
	f.c.fn = func(commandSpec) (commandResult, error) {
		if code := f.guard().run(testID, bytes.NewReader(f.hook)); code != 0 {
			t.Fatalf("guard: %d", code)
		}
		b, err := f.fs.read("/var/lib/dpkg/status", 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		// The fake install changed only the binary version; the old source remains.
		f.write("/var/lib/dpkg/status", bytes.Replace(b, []byte("Version: 1.0-1\n"), []byte("Version: 1.0-2\n"), 1))
		return commandResult{started: true, exit: 0}, nil
	}
	if err := f.runner().run(testID); !errors.Is(err, ErrUncertain) {
		t.Fatalf("expected uncertain outcome, got %v", err)
	}
	s, err := f.fs.snapshot(testID)
	if err != nil || s.State != packageupdate.NeedsIntervention || len(s.Results) != 3 || len(s.Result.Packages) != 1 {
		t.Fatalf("expected terminal intervention: %v, %+v", err, s)
	}
	row := s.Result.Packages[0]
	if row.Outcome != "unknown" || row.ObservedVersion != nil || f.f.entries[1].CompletedAt != 0 {
		t.Fatalf("unexpected receipt or completed fence: %+v", row)
	}
	if _, err := f.fs.read(jobFile(testID, "verified.receipt"), packageplanMaxBytes); !os.IsNotExist(err) {
		t.Fatalf("expected no verified receipt, got %v", err)
	}
}
