package windowsservice

import (
	"os"
	"os/exec"
	"testing"
)

func TestObservationWorkerEnvironmentResolvesLayout(t *testing.T) {
	const childMode = "tracebolt-test-observation-environment-child"
	const ambientVariable = "TRACEBOLT_TEST_AMBIENT_WORKER_ENV"
	if len(os.Args) == 3 && os.Args[2] == childMode {
		if _, inherited := os.LookupEnv(ambientVariable); inherited {
			t.Fatal("observation child inherited an ambient variable")
		}
		if _, err := ResolveLayout(); err != nil {
			t.Fatalf("observation child could not resolve its fixed layout: %v", err)
		}
		return
	}
	t.Setenv(ambientVariable, "fixture")
	env, err := ObservationWorkerEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), executable, "-test.run=^TestObservationWorkerEnvironmentResolvesLayout$", childMode)
	command.Env = env
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("observation child failed: %v\n%s", err, out)
	}
}
