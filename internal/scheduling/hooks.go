package scheduling

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"unicode/utf8"
)

var clients = []struct{ agent, path string }{
	{"codex", ".codex/hooks.json"},
	{"claude", ".claude/settings.json"},
}
var events = []string{"SessionStart", "UserPromptSubmit", "Stop", "SessionEnd"}

type hookState struct {
	Target                    string
	CreatedFile, CreatedHooks bool
	CreatedEvents             map[string]bool
}

type object = map[string]any

// Reject duplicate keys before decoding settings so a rewrite cannot silently
// discard one of two hooks. UseNumber keeps unrelated integer values intact.
func decode(data []byte, target any) error {
	invalid := errors.New("invalid or ambiguous scheduling JSON")
	if !utf8.Valid(data) || !json.Valid(data) {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var walk func() bool
	walk = func() bool {
		token, err := d.Token()
		if err != nil {
			return false
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return true
		}
		seen := map[string]bool{}
		for d.More() {
			if delim == '{' {
				key, err := d.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
			}
			if !walk() {
				return false
			}
		}
		_, err = d.Token()
		return err == nil
	}
	if !walk() {
		return invalid
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	d.DisallowUnknownFields()
	if d.Decode(target) != nil {
		return invalid
	}
	return nil
}

func group(bin, id, agent, event string) object {
	quoted := "'" + strings.ReplaceAll(bin, "'", "'\\''") + "'"
	cmd := quoted + " hook " + agent + " " + event + " # agent-cleanup:" + id
	return object{"hooks": []any{object{"type": "command", "command": cmd}}}
}

func (t *transaction) hooks(home, bin string, old, next *state) error {
	targets := map[string]bool{}
	for _, c := range clients {
		f, err := read(filepath.Join(home, c.path), true)
		if err != nil {
			return err
		}
		if targets[f.path] {
			return errors.New("shared hook settings target")
		}
		targets[f.path] = true
		data, meta, err := settings(f, c.agent, bin, old, next.ID)
		if err != nil {
			return fmt.Errorf("%s hooks: %w", c.agent, err)
		}
		if bin != "" {
			next.Clients[c.agent] = meta
		}
		if err = t.write(f, data); err != nil {
			return err
		}
	}
	return nil
}

func settings(f file, agent, bin string, old *state, id string) ([]byte, hookState, error) {
	meta, managed := old.Clients[agent]
	invalid := errors.New("settings structure or managed entry changed")
	if managed && (meta.Target != f.path || f.info == nil) {
		return nil, meta, invalid
	}
	root := object{}
	if f.info != nil {
		if err := decode(f.data, &root); err != nil || root == nil {
			return nil, meta, invalid
		}
	}
	raw, hasHooks := root["hooks"]
	hooks, ok := raw.(object)
	if !hasHooks && !managed {
		hooks = object{}
		root["hooks"] = hooks
	} else if !ok {
		return nil, meta, invalid
	}
	if !managed {
		meta = hookState{f.path, f.info == nil, !hasHooks, map[string]bool{}}
	}
	for _, event := range events {
		value, exists := hooks[event]
		list, ok := value.([]any)
		if exists && !ok {
			return nil, meta, invalid
		}
		if managed {
			idx := -1
			expected := group(old.HookBin, id, agent, event)
			for i, item := range list {
				if reflect.DeepEqual(item, expected) {
					if idx >= 0 {
						return nil, meta, invalid
					}
					idx = i
				}
			}
			if idx < 0 {
				return nil, meta, invalid
			}
			if bin != "" {
				list[idx] = group(bin, id, agent, event)
			} else {
				list = append(list[:idx], list[idx+1:]...)
			}
		} else {
			meta.CreatedEvents[event] = !exists
			list = append(list, group(bin, id, agent, event))
		}
		hooks[event] = list
		if len(list) == 0 && meta.CreatedEvents[event] {
			delete(hooks, event)
		}
	}
	if bin == "" {
		if meta.CreatedHooks && len(hooks) == 0 {
			delete(root, "hooks")
		}
		if meta.CreatedFile && len(root) == 0 {
			return nil, meta, nil
		}
	} else if managed && old.HookBin == bin {
		return f.data, meta, nil
	}
	data, err := json.MarshalIndent(root, "", "  ")
	return append(data, '\n'), meta, err
}
