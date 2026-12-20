package guard

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
)

func mountPoints() (map[string]bool, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil || len(data) == 0 {
		return nil, unsafePath
	}
	mounts := make(map[string]bool)
	decode := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for line := range bytes.Lines(data) {
		fields := bytes.Fields(line)
		if len(fields) < 10 {
			return nil, unsafePath
		}
		mounts[decode.Replace(string(fields[4]))] = true
	}
	return mounts, nil
}

func activity(ctx context.Context, ids map[key]bool) error {
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return unknown
	}
	seen := false
	for _, proc := range procs {
		if err := ctx.Err(); err != nil {
			return err
		}
		pid, err := strconv.Atoi(proc.Name())
		if err != nil {
			continue
		}
		dir := "/proc/" + proc.Name()
		// A different UID may still hold an inherited descriptor. If the
		// process is alive but inaccessible, defer collection.
		if pid == os.Getpid() {
			seen = true
		}
		if err := checkProcess(dir, ids); err != nil {
			if _, gone := os.Stat(dir); os.IsNotExist(gone) {
				continue
			}
			return err
		}
	}
	if !seen {
		return unknown
	}
	return ctx.Err()
}

func checkProcess(dir string, ids map[key]bool) error {
	files, err := os.ReadDir(dir + "/fd")
	if err != nil {
		return unknown
	}
	paths := []string{dir + "/cwd", dir + "/exe"}
	for _, file := range files {
		paths = append(paths, dir+"/fd/"+file.Name())
	}
	for _, path := range paths {
		f, err := os.Stat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return unknown
		}
		if ids[id(f)] {
			return busy
		}
	}
	// A memory mapping remains active even after close(2).
	maps, err := os.ReadFile(dir + "/maps")
	if err != nil {
		return unknown
	}
	for line := range bytes.Lines(maps) {
		fields := bytes.Fields(line)
		if len(fields) < 5 {
			return unknown
		}
		if string(fields[4]) == "0" {
			continue
		}
		major, minor, ok := strings.Cut(string(fields[3]), ":")
		a, e1 := strconv.ParseUint(major, 16, 32)
		b, e2 := strconv.ParseUint(minor, 16, 32)
		ino, e3 := strconv.ParseUint(string(fields[4]), 10, 64)
		if !ok || e1 != nil || e2 != nil || e3 != nil {
			return unknown
		}
		dev := (a&0xfff)<<8 | (a&^0xfff)<<32 | b&0xff | (b&^0xff)<<12
		if ids[key{dev, ino}] {
			return busy
		}
	}
	return nil
}
