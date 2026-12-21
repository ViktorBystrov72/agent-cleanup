package policy

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Each pressure sample exercises all 32 combinations. Only the mask with
// exactly the verified and finished bits set can pass.
func checkVectors(t *testing.T, calls, expected *bytes.Buffer) {
	t.Helper()
	for _, sample := range []struct {
		free uint64
		tier string
	}{
		{0, "emergency"}, {39, "emergency"},
		{40, "low"}, {41, "low"}, {69, "low"},
		{70, "watch"}, {71, "watch"}, {99, "watch"},
		{100, "normal"}, {101, "normal"}, {math.MaxUint64, "normal"},
	} {
		for mask := 0; mask < 32; mask++ {
			verified, finished := mask&1 != 0, mask&2 != 0
			active, shared, protected := mask&4 != 0, mask&8 != 0, mask&16 != 0
			tier, eligible := Decide(sample.free, verified, finished, active, shared, protected)
			if tier != sample.tier || eligible != (mask == 3) {
				t.Fatalf("free=%d mask=%05b: got %s %t, want %s %t", sample.free, mask, tier, eligible, sample.tier, mask == 3)
			}
			fmt.Fprintf(calls, "    report(decide(%du64, %t, %t, %t, %t, %t));\n", sample.free, verified, finished, active, shared, protected)
			fmt.Fprintf(expected, "%s %t\n", tier, eligible)
		}
	}
}

func TestDecide(t *testing.T) {
	var calls, expected bytes.Buffer
	checkVectors(t, &calls, &expected)
	t.Run("Rattle", func(t *testing.T) {
		source, err := os.ReadFile("../../rattle/policy.rt")
		if err != nil {
			t.Fatal(err)
		}
		// The native wrapper compares its physical working directory with the
		// input path. macOS commonly exposes TMPDIR through the /var alias.
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		main := filepath.Join(dir, "main.rt")
		harness := string(source) + `
fn report(result: (&'static str, bool)) {
    println!("{} {}", result.0, result.1);
}

fn main() {
` + calls.String() + "}\n"
		if err := os.WriteFile(main, []byte(harness), 0600); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
			wrapper := os.Getenv("RATTLE_MAC_WRAPPER")
			if wrapper == "" {
				t.Skip("optional macOS port requires RATTLE_MAC_WRAPPER")
			}
			if !filepath.IsAbs(wrapper) {
				t.Fatal("RATTLE_MAC_WRAPPER must be an absolute path")
			}
			run := exec.Command(wrapper, main)
			run.Env = []string{"PATH=/usr/bin:/bin"}
			run.Dir = dir
			checkExecution(t, run, expected.String())
			return
		}
		if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
			t.Skip("Rattle requires x86-64 Linux with AVX2")
		}
		cpu, err := os.ReadFile("/proc/cpuinfo")
		if err != nil || !bytes.Contains(cpu, []byte(" avx2 ")) {
			t.Skip("Rattle requires AVX2 support")
		}
		root := os.Getenv("RATTLE_ROOT")
		if root == "" {
			t.Skip("set RATTLE_ROOT to the prepared upstream rattle directory")
		}
		binary := filepath.Join(dir, "vectors")
		const libs = "core,os,access,heap,global,alloc,std"
		args := []string{"build", "--unproved", "--crate-name", "vectors", "--output", binary, "--library-crates", libs}
		for _, lib := range strings.Split(libs, ",") {
			args = append(args, lib+"="+filepath.Join(root, "bazel-bin/library", lib, lib+".rti"))
		}
		args = append(args, "vectors="+main+",core,std")
		build := exec.Command(filepath.Join(root, "build/rattle"), args...)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("Rattle build: %v\n%s", err, out)
		}
		run := exec.Command(binary)
		run.Dir = dir
		checkExecution(t, run, expected.String())
	})
}

func checkExecution(t *testing.T, run *exec.Cmd, expected string) {
	t.Helper()
	out, err := run.Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := compareResults(expected, string(out)); err != nil {
		t.Fatal(err)
	}
	t.Logf("matched %d Go decisions", strings.Count(expected, "\n"))
}

func compareResults(expected, actual string) error {
	want, got := strings.Split(expected, "\n"), strings.Split(actual, "\n")
	if len(want) != len(got) {
		return fmt.Errorf("Rattle returned %d complete lines, want %d", len(got)-1, len(want)-1)
	}
	for i, line := range want {
		if got[i] != line {
			return fmt.Errorf("vector %d: Rattle %q, Go %q", i, got[i], line)
		}
	}
	return nil
}

func TestCompareResults(t *testing.T) {
	const expected = "emergency false\nnormal true\n"
	if err := compareResults(expected, expected); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{"", "emergency false\n", expected + "extra\n",
		"emergency true\nnormal true\n", "low false\nnormal true\n"} {
		if compareResults(expected, output) == nil {
			t.Errorf("accepted unexpected output %q", output)
		}
	}
}
