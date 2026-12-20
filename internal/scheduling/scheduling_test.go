package scheduling

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fake struct {
	active map[string]string
	calls  int
	fail   int
	onFail func()
}

func (c *fake) loaded(label, path string) (bool, error) {
	return c.active[label] != "", nil
}
func (c *fake) change(action, label, path string) error {
	c.calls++
	if c.fail == c.calls {
		if c.onFail != nil {
			c.onFail()
		}
		return errors.New("simulated launchd failure")
	}
	switch action {
	case "bootstrap":
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if c.active[label] != "" {
			return errors.New("duplicate service")
		}
		c.active[label] = string(data)
	case "bootout":
		if c.active[label] == "" {
			return errors.New("missing service")
		}
		delete(c.active, label)
	default:
		return errors.New("unexpected action")
	}
	return nil
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func put(t *testing.T, path, data string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(path), 0700))
	must(t, os.WriteFile(path, []byte(data), 0600))
}
func get(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	return string(data)
}

const original = `{"hooks":{"Stop":[{"matcher":"keep","hooks":[]}],"SessionEnd":[]},"n":9007199254740993}`

func fixture(t *testing.T) (string, *fake) {
	t.Helper()
	home := t.TempDir()
	put(t, filepath.Join(home, "shared settings"), original)
	must(t, os.Mkdir(filepath.Join(home, ".codex"), 0700))
	must(t, os.Symlink("../shared settings", filepath.Join(home, ".codex/hooks.json")))
	return home, &fake{active: map[string]string{}}
}

func TestLifecycle(t *testing.T) {
	home, c := fixture(t)
	bin := filepath.Join(home, "a'b & <c>")
	codex := filepath.Join(home, ".codex/hooks.json")
	claude := filepath.Join(home, ".claude/settings.json")
	must(t, reconcile(bin, home, true, c))
	first := get(t, codex)
	must(t, reconcile(bin, home, true, c))
	if first != get(t, codex) || c.calls != 4 || len(c.active) != 4 {
		t.Fatal("install was not idempotent")
	}
	for name, interval := range map[string]string{"watchdog": "300", "merges": "600", "collect": "3600", "audit": "86400"} {
		label := "io.github.agent-cleanup." + name
		d := xml.NewDecoder(strings.NewReader(c.active[label]))
		var values []string
		for {
			token, err := d.Token()
			if err == io.EOF {
				break
			}
			must(t, err)
			if v, ok := token.(xml.CharData); ok && strings.TrimSpace(string(v)) != "" {
				values = append(values, string(v))
			}
		}
		if !reflect.DeepEqual(values, []string{"Label", label, "ProgramArguments", bin, "tick", name, "StartInterval", interval, "EnvironmentVariables", "PATH", jobPath}) {
			t.Fatal(values)
		}
	}
	for _, client := range clients {
		var doc object
		must(t, decode([]byte(get(t, filepath.Join(home, client.path))), &doc))
		hooks := doc["hooks"].(object)
		for _, event := range []string{"SessionStart", "UserPromptSubmit", "Stop", "SessionEnd"} {
			list := hooks[event].([]any)
			entry := list[len(list)-1].(object)["hooks"].([]any)[0].(object)
			if !strings.HasPrefix(entry["command"].(string), "'"+home+"/a'\\''b & <c>' hook "+client.agent+" "+event+" #") {
				t.Fatal(entry)
			}
		}
	}
	must(t, reconcile(bin+"2", home, true, c))
	if c.calls != 12 || !strings.Contains(get(t, claude), "2' hook claude Stop") {
		t.Fatal("upgrade failed")
	}
	put(t, claude, strings.Replace(get(t, claude), "{", `{"extra":true,`, 1))
	must(t, reconcile("", home, false, c))
	must(t, reconcile("", home, false, c))
	if len(c.active) != 0 {
		t.Fatal("jobs remain")
	}
	dest, err := os.Readlink(codex)
	must(t, err)
	if dest != "../shared settings" {
		t.Fatal("lost symlink")
	}
	var got, want object
	must(t, decode([]byte(get(t, codex)), &got))
	must(t, decode([]byte(original), &want))
	if !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	if strings.Join(strings.Fields(get(t, claude)), "") != `{"extra":true}` {
		t.Fatal("lost unrelated settings")
	}
}

func TestRollbackUnderDiskPressure(t *testing.T) {
	home, c := fixture(t)
	policy := filepath.Join(home, "profile")
	put(t, policy, "probation dry-run")
	c.fail = 3
	c.onFail = func() { put(t, policy, "probation dry-run below 40 GiB") }
	if reconcile(filepath.Join(home, "bin"), home, true, c) == nil {
		t.Fatal("expected failure")
	}
	if len(c.active) != 0 || get(t, filepath.Join(home, "shared settings")) != original || get(t, policy) != "probation dry-run below 40 GiB" {
		t.Fatal("incorrect rollback")
	}
	for _, name := range []string{".claude", "Library", ".agent-cleanup-scheduling.json"} {
		if _, err := os.Stat(filepath.Join(home, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(name, err)
		}
	}
}

func TestRollbackKeepsConcurrentEdit(t *testing.T) {
	home, c := fixture(t)
	c.fail = 2
	path := filepath.Join(home, "shared settings")
	c.onFail = func() { put(t, path, "concurrent edit") }
	if err := reconcile(filepath.Join(home, "bin"), home, true, c); err == nil || !strings.Contains(err.Error(), "concurrent edit") {
		t.Fatal(err)
	}
	if get(t, path) != "concurrent edit" {
		t.Fatal("overwrote concurrent edit")
	}
}

func TestRefuseUnverifiedData(t *testing.T) {
	for _, data := range []string{`null`, `{bad`, `{"hooks":null}`, `{"hooks":{},"hooks":{}}`, `{"hooks":{"Stop":42}}`} {
		home, c := fixture(t)
		p := filepath.Join(home, ".claude/settings.json")
		put(t, p, data)
		bin := filepath.Join(home, "bin")
		if reconcile(bin, home, true, c) == nil || get(t, p) != data || get(t, filepath.Join(home, "shared settings")) != original {
			t.Fatal(data)
		}
		must(t, reconcile(bin, home, false, c))
		path := filepath.Join(home, "Library/LaunchAgents", jobs[3].label()+".plist")
		put(t, path, "foreign")
		if reconcile("", home, false, c) == nil || get(t, path) != "foreign" || len(c.active) != 4 || get(t, p) != data {
			t.Fatal("ownership check failed")
		}
	}
}

func TestFailedUpgrade(t *testing.T) {
	home, c := fixture(t)
	bin := filepath.Join(home, "bin")
	must(t, reconcile(bin, home, true, c))
	before := get(t, filepath.Join(home, "shared settings"))
	c.fail = c.calls + 4
	if reconcile(bin+"2", home, true, c) == nil {
		t.Fatal("expected failure")
	}
	if len(c.active) != 4 || before != get(t, filepath.Join(home, "shared settings")) {
		t.Fatal("failed to restore settings")
	}
	for _, j := range jobs {
		if !bytes.Equal([]byte(c.active[j.label()]), j.plist(bin)) {
			t.Fatal("wrong job restored")
		}
	}
	must(t, reconcile("", home, false, c))
}

func TestShellHookArgumentsAndInput(t *testing.T) {
	home, c := fixture(t)
	bin := filepath.Join(home, "agent's cli; false")
	put(t, bin, "#!/bin/sh\nprintf '%s\\n' \"$@\"\ncat\n")
	must(t, os.Chmod(bin, 0700))
	must(t, reconcile(bin, home, true, c))
	for _, client := range clients {
		var settings object
		must(t, decode([]byte(get(t, filepath.Join(home, client.path))), &settings))
		for _, event := range events {
			groups := settings["hooks"].(object)[event].([]any)
			handler := groups[len(groups)-1].(object)["hooks"].([]any)[0].(object)
			cmd := exec.Command("/bin/sh", "-c", handler["command"].(string))
			cmd.Env = []string{"HOME=" + home, "PATH=/bin:/usr/bin"}
			cmd.Stdin = strings.NewReader(`{"session_id":"fixture"}`)
			out, err := cmd.Output()
			must(t, err)
			if string(out) != "hook\n"+client.agent+"\n"+event+"\n"+`{"session_id":"fixture"}` {
				t.Fatal(string(out))
			}
		}
	}
}

func TestNoHooksAndChangedOwnership(t *testing.T) {
	home, c := fixture(t)
	bin := filepath.Join(home, "bin")
	must(t, reconcile(bin, home, false, c))
	if get(t, filepath.Join(home, "shared settings")) != original {
		t.Fatal("unexpected hook edit")
	}
	must(t, reconcile(bin, home, true, c))
	file := filepath.Join(home, ".claude/settings.json")
	edited := strings.Replace(get(t, file), " hook claude Stop", " custom", 1)
	put(t, file, edited)
	if reconcile("", home, false, c) == nil || get(t, file) != edited || c.calls != 4 {
		t.Fatal("unverified hook removed")
	}
}

func TestLaunchAgentPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	const want = "/usr/bin:/bin:/usr/sbin:/sbin:/Applications/bb.app/Contents/Resources/app.asar.unpacked/node_modules/bb-app/host-daemon/dist:/Applications/Docker.app/Contents/Resources/bin:/opt/homebrew/bin:/usr/local/bin"
	for _, j := range jobs {
		var plist struct {
			Env struct {
				Key  string `xml:"key"`
				Path string `xml:"string"`
			} `xml:"dict>dict"`
		}
		must(t, xml.Unmarshal(j.plist("/bin/example"), &plist))
		if plist.Env.Key != "PATH" || plist.Env.Path != want {
			t.Fatal(j.name, plist.Env)
		}
	}
}

func TestUpgradeFromPlistWithoutPath(t *testing.T) {
	home, c := fixture(t)
	bin := filepath.Join(home, "bin")
	must(t, reconcile(bin, home, false, c))
	j := jobs[0]
	path := filepath.Join(home, "Library/LaunchAgents", j.label()+".plist")
	before, _, ok := strings.Cut(get(t, path), "  <key>EnvironmentVariables</key>")
	if !ok {
		t.Fatal("missing environment")
	}
	legacy := before + "</dict>\n</plist>\n"
	put(t, path, legacy)
	c.active[j.label()] = legacy
	must(t, reconcile(bin, home, false, c))
	if c.calls != 6 || c.active[j.label()] != string(j.plist(bin)) {
		t.Fatal("legacy job not refreshed")
	}
	put(t, path, strings.Replace(get(t, path), jobPath, "/unexpected", 1))
	if reconcile(bin, home, false, c) == nil || c.calls != 6 {
		t.Fatal("accepted modified PATH")
	}
}
