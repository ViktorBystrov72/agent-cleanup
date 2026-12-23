package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/ViktorBystrov72/agent-cleanup/internal/guard"
	"github.com/ViktorBystrov72/agent-cleanup/internal/policy"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

func pressureTier(free uint64) string {
	tier, _ := policy.Decide(tierInput(free), false, false, false, false, false)
	return tier
}

type pressureSnapshot struct {
	Time           time.Time `json:"time"`
	Free           *uint64   `json:"free_bytes"`
	Tier           string    `json:"tier"`
	Registered     *int      `json:"registered"`
	Observed       *int      `json:"observed"`
	TrimEnabled    bool      `json:"bb_go_cache_trim"`
	Automatic      bool      `json:"automatic"`
	Failed         bool      `json:"collection_failed"`
	LastTier       string    `json:"last_alert_tier,omitempty"`
	LastAlert      time.Time `json:"last_alert"`
	DeliveryFailed bool      `json:"delivery_failed,omitempty"`
}

func (app application) watchdog(ctx context.Context, c config) error {
	// Alerting must still work if a policy failure prevented collection.
	err := app.collect(ctx, c, "watchdog", c.automatic(time.Now()), "", true)
	return errors.Join(err, recordPressure(ctx, c, err != nil, time.Now().UTC(), space, notifyMac))
}

type notifyFunc func(context.Context, string) error

func recordPressure(ctx context.Context, c config, failed bool, now time.Time, measure func(string) (uint64, error), notify notifyFunc) error {
	l, err := lock(c.state, "pressure")
	if err != nil {
		return err
	}
	defer l.Close()
	file := filepath.Join(c.state, "pressure.json")
	p := pressureSnapshot{Time: now, Tier: "unknown", Automatic: c.automatic(now), TrimEnabled: c.BBGoCacheTrim, Failed: failed}
	if f, e := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0); e == nil {
		var prev pressureSnapshot
		if info, e := f.Stat(); e == nil && info.Mode().IsRegular() && info.Size() <= 4096 {
			if json.NewDecoder(io.LimitReader(f, 4096)).Decode(&prev) == nil {
				p.LastTier, p.LastAlert = prev.LastTier, prev.LastAlert
			}
		}
		f.Close()
	}
	registryErr := withStore(c, func(s *registry.Store) error {
		rs, e := s.List()
		if e != nil {
			return e
		}
		n := len(rs)
		p.Registered = &n
		count, e := s.ObservationCount()
		if e == nil {
			p.Observed = &count
		}
		return e
	})
	free, measureErr := measure(c.state)
	if measureErr == nil {
		p.Free = &free
		p.Tier = pressureTier(free)
		if p.Tier != "emergency" && p.Tier != "low" {
			p.LastTier, p.LastAlert = "", time.Time{}
		} else if c.PressureAlerts && (p.LastAlert.IsZero() || now.Before(p.LastAlert) || now.Sub(p.LastAlert) >= 6*time.Hour || p.Tier == "emergency" && p.LastTier != "emergency") {
			msg := fmt.Sprintf("Disk pressure %s. %.1f GiB free.", p.Tier, float64(free)/gib)
			switch {
			case failed:
				msg += " Cleanup failed. Run agent-cleanup doctor."
			case registryErr != nil:
				msg += " Registry unavailable."
			case *p.Registered == 0 && c.BBGoCacheTrim:
				msg += " No persistent registrations. Check agent-cleanup bb-cache-plan."
			case *p.Registered == 0:
				msg += " No registered resources. Check agent-cleanup report."
			default:
				msg += " Check agent-cleanup report."
			}
			if notify(ctx, msg) == nil {
				p.LastTier, p.LastAlert = p.Tier, now
			} else {
				p.DeliveryFailed = true
			}
		}
	}
	return errors.Join(measureErr, registryErr, p.write(file))
}

func (p pressureSnapshot) write(path string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pressure-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(p)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func notifyMac(ctx context.Context, message string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("macOS notifications unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/osascript", "-e", `on run argv
display notification (item 1 of argv) with title "agent-cleanup"
end run`, message).Run()
}

func promptAdvice(c config, free uint64, w io.Writer) error {
	if !c.PressureAlerts || free >= 70*gib {
		return nil
	}
	base := defaults(c.home).Roots[0]
	if !c.managed(filepath.Join(base, "job-probe")) {
		return nil
	}
	info, err := os.Lstat(base)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return nil
	}
	if _, err = guard.Identity(base); err != nil {
		return nil
	}
	for _, path := range c.protected() {
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			continue
		}
		real, e := filepath.EvalSymlinks(path)
		if e != nil || overlap(real, base) {
			return nil
		}
	}
	msg := "Disk pressure " + pressureTier(free) + ". Reuse existing dependencies. Avoid large copies in BB storage. For an isolated disposable Go build cache use: " + `agent-cleanup run --kind cache --purpose build-cache go-check -- sh -c 'GOCACHE="$TMPDIR/go-build" go test ./...'` + ". Keep deliverables outside temporary directories. Do not delete unregistered files."
	return json.NewEncoder(w).Encode(map[string]any{"hookSpecificOutput": map[string]string{"hookEventName": "UserPromptSubmit", "additionalContext": msg}})
}
