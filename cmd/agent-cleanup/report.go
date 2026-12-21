package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/ViktorBystrov72/agent-cleanup/internal/audit"
	"github.com/ViktorBystrov72/agent-cleanup/internal/evidence"
	"github.com/ViktorBystrov72/agent-cleanup/internal/model"
	"github.com/ViktorBystrov72/agent-cleanup/internal/registry"
)

func activity(ctx context.Context, c config, kind string) (model.Activity, error) {
	var a model.Activity
	err := withStore(c, func(s *registry.Store) error {
		var err error
		if a.Resources, err = s.List(); err != nil {
			return err
		}
		if a.Observations, err = s.ObservationsOf(kind); err != nil {
			return err
		}
		if a.Summary, err = s.Summary(); err != nil {
			return err
		}
		incomplete, err := s.IncompleteScans()
		if err != nil {
			return err
		}
		configured := make(map[string]string)
		for _, root := range c.Inventory {
			configured[root.Path] = root.Kind
			if (kind == "" || kind == root.Kind) && slices.Contains(incomplete, root.Path) {
				a.Warnings = append(a.Warnings, "Incomplete inventory: "+root.Path)
			}
		}
		a.Observations = slices.DeleteFunc(a.Observations, func(o model.Observation) bool {
			return configured[o.Root] != o.Kind
		})
		return nil
	})
	if err != nil {
		return model.Activity{}, err
	}
	for i := range a.Observations {
		o := &a.Observations[i]
		if ctx.Err() != nil {
			return model.Activity{}, ctx.Err()
		}
		// Never attribute activity to a replacement at a previously seen path.
		if o.Stale || ((o.Agent != "" || o.Kind == "worktree") && !samePath(*o)) {
			o.Stale, o.Agent, o.Evidence = true, "", ""
		}
	}
	if err := evidence.Overlay(ctx, a.Observations, c.BBHost, c.NodeDir); err != nil {
		a.Warnings = append(a.Warnings, "BB attribution unavailable. Only local hints are shown.")
	}
	return a, ctx.Err()
}

func inventoryCommand(ctx context.Context, c config, args []string) error {
	f := flag.NewFlagSet("inventory", flag.ContinueOnError)
	kind := f.String("kind", "", "restrict output to a single inventory kind")
	asJSON := f.Bool("json", false, "output the observations as JSON")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !slices.Contains([]string{"", "worktree", "build", "test", "review", "cache", "go-module", "shared-cache"}, *kind) {
		return errors.New("expected inventory [--kind KIND] [--json]")
	}
	a, err := activity(ctx, c, *kind)
	if err != nil {
		return err
	}
	for _, warning := range a.Warnings {
		fmt.Fprintf(os.Stderr, "warning=%q\n", warning)
	}
	if *asJSON {
		if a.Observations == nil {
			a.Observations = []model.Observation{}
		}
		return json.NewEncoder(os.Stdout).Encode(a.Observations)
	}
	owners := map[string]string{}
	for _, r := range a.Resources {
		owners[r.Path] = r.Identity
	}
	for _, o := range a.Observations {
		agent := o.Agent
		if agent == "" {
			agent = "unknown"
		}
		fmt.Printf("%s registered=%t stale=%t allocated=%d agent=%q source=%q path=%q", o.Kind,
			owners[o.Path] == o.Identity && o.Identity != "", o.Stale, o.Allocated, agent, o.Evidence, o.Path)
		if o.Kind == "worktree" {
			fmt.Printf(" task=%q branch=%q sha=%q request=%q state=%q target=%q", o.Task, o.Branch, o.SHA, o.MergeURL, o.State, o.Target)
		}
		fmt.Printf(" issue=%q\n", o.Issue)
	}
	return nil
}

func report(ctx context.Context, c config, w io.Writer) error {
	a, err := activity(ctx, c, "")
	if err != nil {
		return err
	}
	return audit.WriteActivity(w, a)
}

func auditCommand(ctx context.Context, c config) error {
	var warnings []string
	if err := refresh(ctx, c, "audit", defaultLimit, true); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		warnings = append(warnings, "Package inventory unavailable. Prior entries may be out of date.")
	}
	return snapshot(ctx, c, warnings...)
}
