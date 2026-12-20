package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSource(t *testing.T) {
	base, err := os.ReadFile("../../rattle/policy.rt")
	if err != nil {
		t.Fatal(err)
	}
	src := Source()
	if !strings.HasPrefix(src, string(base)) || strings.Count(src, "fn main()") != 1 {
		t.Fatal("expected the original policy followed by one main function")
	}
	if !strings.Contains(src, fmt.Sprintf("agent-cleanup/rattle/v1 %x", sha256.Sum256(base))) {
		t.Fatal("missing source fingerprint")
	}
	_, loop, ok := strings.Cut(src, "let mut free = 0u64;\n    while free < 101 {\n")
	if !ok || strings.Count(src, "report(decide(") != 32 {
		t.Fatal("missing loop or wrong number of calls")
	}
	for mask := range 32 {
		call := fmt.Sprintf("        report(decide(free, %t, %t, %t, %t, %t));\n",
			mask&1 != 0, mask&2 != 0, mask&4 != 0, mask&8 != 0, mask&16 != 0)
		loop, ok = strings.CutPrefix(loop, call)
		if !ok {
			t.Fatalf("wrong call for mask %05b", mask)
		}
	}
	if strings.TrimSpace(loop) != "free = free + 1;\n    }\n}" {
		t.Fatal("unexpected loop ending")
	}
}

func TestExpectedOutput(t *testing.T) {
	lines := strings.Split(string(expectedOutput()), "\n")
	if len(lines) < 1 || lines[0] != protocolHeader() {
		t.Fatal("bad version")
	}
	lines = lines[1:]
	if len(lines) != 3233 || lines[3232] != "" {
		t.Fatal("expected 3232 complete lines")
	}
	for i, line := range lines[:3232] {
		free, mask := i/32, i%32
		tier := "normal"
		switch {
		case free < 40:
			tier = "emergency"
		case free < 70:
			tier = "low"
		case free < 100:
			tier = "watch"
		}
		if line != fmt.Sprintf("%s %t", tier, mask == 3) {
			t.Fatalf("free=%d mask=%05b: got %q", free, mask, line)
		}
	}
}

func TestVerifyRejectsInvalidInput(t *testing.T) {
	header := make([]byte, 40)
	for offset, value := range map[int]uint32{0: 0xfeedfacf, 4: 0x0100000c, 12: 2, 16: 1, 20: 8} {
		binary.LittleEndian.PutUint32(header[offset:], value)
	}
	if !arm64Executable(header) {
		t.Fatal("arm64 executable header not recognized")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Verify(ctx, header); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled verification: %v", err)
	}
	for name, data := range map[string][]byte{
		"missing": nil, "script": []byte("#!/bin/sh\n"), "short header": header[:31],
		"short commands": header[:39], "bad magic": bytes.Clone(header),
		"x86": bytes.Clone(header), "object": bytes.Clone(header),
	} {
		t.Run(name, func(t *testing.T) {
			switch name {
			case "bad magic":
				data[0] = 0
			case "x86":
				data[4] = 7
			case "object":
				data[12] = 1
			}
			if arm64Executable(data) || Verify(t.Context(), data) == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}

func TestInstallerWorkspace(t *testing.T) {
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(parent, "rattle-")
	if err != nil || !privateWorkspace(root) {
		t.Fatalf("private workspace rejected: %v", err)
	}
	link := filepath.Join(parent, "rattle-link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "rattle-relative", parent, root + "/.", link, root + "-missing"} {
		t.Setenv("AGENT_CLEANUP_RATTLE_WORK", path)
		if err := VerifyForInstall(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "workspace") {
			t.Errorf("accepted unsafe workspace %q", path)
		}
	}
	for _, path := range []string{root, parent} {
		if err := os.Chmod(path, 0770); err != nil {
			t.Fatal(err)
		}
		if privateWorkspace(root) {
			t.Error("accepted a writable workspace component")
		}
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyNativeTimeout(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || os.Geteuid() == 0 {
		t.Skip("native verification requires unprivileged macOS arm64")
	}
	source := `#include <stdio.h>
#include <unistd.h>

int main(void) {
    puts("` + protocolHeader() + `");
    for (int free = 0; free <= 100; free++) {
        const char *tier = free < 40 ? "emergency" : free < 70 ? "low" :
                           free < 100 ? "watch" : "normal";
        for (int mask = 0; mask < 32; mask++)
            printf("%s %s\n", tier, mask == 3 ? "true" : "false");
    }
    if (fflush(stdout) != 0) return 1;
#if HANG
    for (;;) pause();
#endif
    return 0;
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "helper.c"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	build := func(mode string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "/usr/bin/clang", "-arch", "arm64", "-DHANG="+mode, "helper.c", "-o", "helper")
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + dir, "HOME=" + dir}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("clang: %v\n%s", err, out)
		}
		data, err := os.ReadFile(filepath.Join(dir, "helper"))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	t.Setenv("AGENT_CLEANUP_RATTLE_WORK", "ignored-by-collection")
	if err := Verify(t.Context(), build("0")); err != nil {
		t.Fatalf("valid helper: %v", err)
	}

	// Complete output is insufficient if the helper never exits.
	hanging := build("1")
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if err := Verify(ctx, hanging); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hanging helper: got %v, want deadline exceeded", err)
	}
	// Distinguish the caller's deadline from Verify's five-second fallback.
	if elapsed := time.Since(start); elapsed >= 4*time.Second {
		t.Fatalf("caller deadline ignored: verification took %v", elapsed)
	}

	parent, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	work, err := os.MkdirTemp(parent, "rattle-")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_CLEANUP_RATTLE_WORK", work)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- VerifyForInstall(ctx, hanging) }()
	deadline := time.Now().Add(4 * time.Second)
	for {
		copies, err := filepath.Glob(filepath.Join(work, "policy-*", "vectors"))
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("installer did not create a private copy: %v", err)
		}
		if len(copies) == 1 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("verification ended before interruption: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	stop()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected interruption result: %v", err)
	}
	if files, err := os.ReadDir(work); err != nil || len(files) != 0 {
		t.Fatalf("verification left temporary files: %v %v", files, err)
	}
}

func TestOutputCheck(t *testing.T) {
	want := expectedOutput()
	staleSource := bytes.Clone(want)
	staleSource[len(protocolHeader())-1] ^= 1
	for name, output := range map[string][]byte{
		"stale source":   staleSource,
		"stale":          bytes.Replace(want, []byte("rattle/v1"), []byte("rattle/v0"), 1),
		"no version":     want[len(protocolHeader())+1:],
		"missing":        nil,
		"truncated":      want[:len(want)-1],
		"extra":          append(bytes.Clone(want), '\n'),
		"wrong tier":     bytes.Replace(want, []byte("normal"), []byte("urgent"), 1),
		"wrong decision": bytes.Replace(want, []byte("true"), []byte("false"), 1),
	} {
		t.Run(name, func(t *testing.T) {
			check := outputCheck{remaining: want}
			if _, err := check.Write(output); err == nil && check.finish() == nil {
				t.Fatal("accepted incorrect output")
			}
		})
	}
	check := outputCheck{remaining: want}
	for chunk := range slices.Chunk(want, 17) {
		if n, err := check.Write(chunk); err != nil || n != len(chunk) {
			t.Fatalf("write returned %d, %v", n, err)
		}
	}
	if err := check.finish(); err != nil {
		t.Fatal(err)
	}
	if _, err := check.Write([]byte("extra")); err == nil {
		t.Fatal("accepted output after the final line")
	}
}
