// SPDX-FileCopyrightText: Copyright 2026 Dash0 Inc.
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/quasilyte/go-ruleguard/ruleguard"
	"golang.org/x/tools/go/analysis"

	"github.com/golangci/golangci-lint/v2/pkg/config"
)

const ruleguardCheck = "ruleguard"

// ruleguardRules holds the rule files gocritic's ruleguard check is configured with.
type ruleguardRules struct {
	names    []string
	contents [][]byte
}

// takeRuleguard removes the ruleguard check from gocritic's settings and returns its rules, or nil
// when gocritic should keep the check. gocritic loads the rules again for every package, which
// takes longer than all of its other checks together.
func takeRuleguard(cfg *config.Config) (*ruleguardRules, error) {
	settings := &cfg.Linters.Settings.Gocritic
	params := settings.SettingsPerCheck[ruleguardCheck]
	globs, ok := params["rules"].(string)
	if !ok || len(params) != 1 || !slices.Contains(settings.EnabledChecks, ruleguardCheck) {
		return nil, nil
	}
	rules := &ruleguardRules{}
	for glob := range strings.SplitSeq(config.NewPlaceholderReplacer(cfg).Replace(globs), ",") {
		names, err := filepath.Glob(strings.TrimSpace(glob))
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("no ruleguard rules match %s", glob)
		}
		for _, name := range names {
			b, err := os.ReadFile(name)
			if err != nil {
				return nil, err
			}
			rules.names = append(rules.names, name)
			rules.contents = append(rules.contents, b)
		}
	}
	settings.EnabledChecks = slices.DeleteFunc(settings.EnabledChecks, func(c string) bool { return c == ruleguardCheck })
	delete(settings.SettingsPerCheck, ruleguardCheck)
	return rules, nil
}

func (r *ruleguardRules) load() (*ruleguard.Engine, error) {
	engine := ruleguard.NewEngine()
	engine.InferBuildContext()
	ctx := &ruleguard.LoadContext{Fset: token.NewFileSet()}
	for i, name := range r.names {
		err := engine.Load(ctx, name, bytes.NewReader(r.contents[i]))
		// A rule about a package the linted module does not depend on cannot match there.
		if _, ok := errors.AsType[*ruleguard.ImportError](err); err != nil && !ok {
			return nil, fmt.Errorf("load %s: %w", name, err)
		}
	}
	return engine, nil
}

// analyzer mirrors go-critic's checkers/ruleguard_checker.go with one engine for all packages.
func (r *ruleguardRules) analyzer() *analysis.Analyzer {
	engine := sync.OnceValues(r.load)
	return &analysis.Analyzer{
		Name: ruleguardCheck,
		Doc:  "Runs the ruleguard rules gocritic is configured with.",
		Run: func(pass *analysis.Pass) (any, error) {
			e, err := engine()
			if err != nil {
				return nil, err
			}
			if len(e.LoadedGroups()) == 0 {
				return nil, nil
			}
			for _, f := range pass.Files {
				err := e.Run(&ruleguard.RunContext{
					Pkg: pass.Pkg, Types: pass.TypesInfo, Sizes: pass.TypesSizes, Fset: pass.Fset,
					TruncateLen: 100,
					Report: func(d *ruleguard.ReportData) {
						diag := analysis.Diagnostic{Pos: d.Node.Pos(), Message: d.Message}
						if s := d.Suggestion; s != nil {
							diag.SuggestedFixes = []analysis.SuggestedFix{{TextEdits: []analysis.TextEdit{
								{Pos: s.From, End: s.To, NewText: s.Replacement},
							}}}
						}
						pass.Report(diag)
					},
				}, f)
				if err != nil {
					return nil, err
				}
			}
			return nil, nil
		},
	}
}
