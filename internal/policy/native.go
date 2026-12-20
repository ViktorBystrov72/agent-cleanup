package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/rattle"
)

func flags(mask int) (verified, finished, active, shared, protected bool) {
	return mask&1 != 0, mask&2 != 0, mask&4 != 0, mask&8 != 0, mask&16 != 0
}

// Bind decisions to a specific protocol and policy revision, even when
// the observed answers of an older helper happen to match.
func protocolHeader() string {
	return fmt.Sprintf("agent-cleanup/rattle/v1 %x", sha256.Sum256([]byte(rattle.Policy())))
}

// Source returns the standalone Rattle program for the full capped input domain.
func Source() string {
	var src strings.Builder
	src.WriteString(rattle.Policy())
	src.WriteString(`
fn report(result: (&'static str, bool)) {
    println!("{} {}", result.0, result.1);
}

fn main() {
    println!("` + protocolHeader() + `");
    let mut free = 0u64;
    while free < 101 {
`)
	for mask := range 32 {
		verified, finished, active, shared, protected := flags(mask)
		fmt.Fprintf(&src, "        report(decide(free, %t, %t, %t, %t, %t));\n",
			verified, finished, active, shared, protected)
	}
	src.WriteString(`        free = free + 1;
    }
}
`)
	return src.String()
}

func expectedOutput() []byte {
	var out bytes.Buffer
	fmt.Fprintln(&out, protocolHeader())
	for free := range uint64(101) {
		for mask := range 32 {
			verified, finished, active, shared, protected := flags(mask)
			tier, eligible := Decide(free, verified, finished, active, shared, protected)
			fmt.Fprintf(&out, "%s %t\n", tier, eligible)
		}
	}
	return out.Bytes()
}

// Check the thin executable header without allocating from untrusted load
// command sizes. The kernel validates the executable when sandbox-exec runs it.
func arm64Executable(data []byte) bool {
	const headerSize = 32
	var h macho.FileHeader
	if len(data) < headerSize {
		return false
	}
	_, err := binary.Decode(data, binary.LittleEndian, &h)
	return err == nil && h.Magic == macho.Magic64 && h.Cpu == macho.CpuArm64 &&
		h.Type == macho.TypeExec && h.Ncmd > 0 && h.Ncmd <= h.Cmdsz/8 &&
		uint64(h.Cmdsz) <= uint64(len(data)-headerSize)
}

const nativeProfile = `(version 1)
(deny default)
(deny network*)
(deny file-write*)
(allow process-exec (literal (param "EXE")))
(allow file-read* file-map-executable
    (literal (param "EXE"))
    (subpath "/usr/lib")
    (subpath "/System/Library/Frameworks")
    (subpath "/System/Library/PrivateFrameworks"))
(allow file-read* (literal "/") (literal "/dev/null") (literal "/dev/urandom"))
(allow sysctl-read (sysctl-name-prefix "hw."))`

// Verify runs a caller-authenticated helper in isolation. A match only
// establishes parity with Decide and never authorizes cleanup by itself.
func Verify(ctx context.Context, data []byte) error {
	return verifyIn(ctx, data, "/private/tmp")
}

// VerifyForInstall lets the installer reclaim the temporary executable
// even if the CLI is forcibly stopped. Collection never uses this setting.
func VerifyForInstall(ctx context.Context, data []byte) error {
	root, ok := os.LookupEnv("AGENT_CLEANUP_RATTLE_WORK")
	if !ok {
		return Verify(ctx, data)
	}
	if !privateWorkspace(root) {
		return errors.New("invalid Rattle installer workspace")
	}
	return verifyIn(ctx, data, root)
}

func privateWorkspace(root string) bool {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !strings.HasPrefix(filepath.Base(root), "rattle-") {
		return false
	}
	uid := uint32(os.Geteuid())
	for path := root; ; path = filepath.Dir(path) {
		st, err := os.Lstat(path)
		if err != nil || !st.IsDir() {
			return false
		}
		owner := st.Sys().(*syscall.Stat_t).Uid
		if path == root && (owner != uid || st.Mode().Perm() != 0700) {
			return false
		}
		if owner != uid && owner != 0 {
			return false
		}
		if st.Mode().Perm()&0022 != 0 && !(owner == 0 && st.Mode()&os.ModeSticky != 0) {
			return false
		}
		if path == "/" {
			return true
		}
	}
}

func verifyIn(ctx context.Context, data []byte, root string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !arm64Executable(data) {
		return errors.New("expected an arm64 Mach-O executable")
	}
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || os.Geteuid() == 0 {
		return errors.New("native policy requires unprivileged macOS arm64")
	}

	dir, err := os.MkdirTemp(root, "policy-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	exe := filepath.Join(dir, "vectors")
	if err := os.WriteFile(exe, data, 0500); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-D", "EXE="+exe, "-p", nativeProfile, exe)
	cmd.Dir = dir
	cmd.Env = []string{}
	cmd.WaitDelay = time.Second
	stdout := &outputCheck{remaining: expectedOutput()}
	cmd.Stdout = stdout
	cmd.Stderr = &outputCheck{}
	err = cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("native policy verification failed: %w", err)
	}
	return stdout.finish()
}

func (c *outputCheck) finish() error {
	if len(c.remaining) != 0 {
		return errors.New("incomplete native policy output")
	}
	return nil
}

// Compare in place so the helper cannot grow a buffer. A write error closes
// the pipe and makes Cmd.Run fail, even if the helper exits successfully.
type outputCheck struct {
	remaining []byte
}

func (c *outputCheck) Write(p []byte) (int, error) {
	if !bytes.HasPrefix(c.remaining, p) {
		return 0, errors.New("unexpected native policy output")
	}
	c.remaining = c.remaining[len(p):]
	return len(p), nil
}
