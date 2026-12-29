// SPDX-FileCopyrightText: Copyright 2026 Dash0 Inc.
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"go/ast"
	"go/token"
	"go/types"
	"io"
	"log"
	"strconv"
	"strings"
	"sync"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/analyzers"
	"github.com/securego/gosec/v2/issue"
	"github.com/securego/gosec/v2/rules"
	"github.com/securego/gosec/v2/taint"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/imports"

	"github.com/golangci/golangci-lint/v2/pkg/config"
	"github.com/golangci/golangci-lint/v2/pkg/goformatters"
	"github.com/golangci/golangci-lint/v2/pkg/goformatters/goimports"
	"github.com/golangci/golangci-lint/v2/pkg/logutils"
	"github.com/golangci/golangci-lint/v2/pkg/result"
)

// fastAnalyzers returns replacements, by linter name, for the linters that spend most of their time
// on work that does not change their findings.
func fastAnalyzers(cfg *config.Config, logger logutils.Log) map[string]*analysis.Analyzer {
	fast := map[string]*analysis.Analyzer{
		"goimports":    fastGoimports(&cfg.Linters.Settings.GoImports, logger),
		"wastedassign": fastWastedassign(),
	}
	if s := &cfg.Linters.Settings.Gosec; s.Severity == "" && s.Confidence == "" {
		fast["gosec"] = fastGosec(s)
	}
	return fast
}

// fastGoimports skips goimports' search for missing and unused imports, which a file that compiles
// does not have. What remains is formatting, and naming the imports whose package name differs from
// the one their path suggests; only files with such an import need the search.
func fastGoimports(settings *config.GoImportsSettings, logger logutils.Log) *analysis.Analyzer {
	const doc = "Checks that files are formatted the way goimports formats them."
	full := goformatters.NewAnalyzer(logger, doc, goimports.New(settings))
	formatOnly := goformatters.NewAnalyzer(logger, doc, importFormatter{})
	return &analysis.Analyzer{
		Name: goimports.Name,
		Doc:  doc,
		Run: func(pass *analysis.Pass) (any, error) {
			needsName := func(f *ast.File) bool {
				for _, spec := range f.Imports {
					path, err := strconv.Unquote(spec.Path.Value)
					if err != nil || path == "C" {
						return true
					}
					if spec.Name == nil && pass.TypesInfo.PkgNameOf(spec).Imported().Name() != assumedPackageName(path) {
						return true
					}
				}
				return false
			}
			some, rest := *pass, *pass
			some.Files, rest.Files = nil, nil
			for _, f := range pass.Files {
				if needsName(f) {
					some.Files = append(some.Files, f)
				} else {
					rest.Files = append(rest.Files, f)
				}
			}
			if _, err := full.Run(&some); err != nil {
				return nil, err
			}
			return formatOnly.Run(&rest)
		},
	}
}

type importFormatter struct{}

func (importFormatter) Name() string { return goimports.Name }

func (importFormatter) Format(filename string, src []byte) ([]byte, error) {
	return imports.Process(filename, src, &imports.Options{Comments: true, TabIndent: true, TabWidth: 8, FormatOnly: true})
}

var taintConfigs = map[string]func() taint.Config{
	analyzers.SQLInjectionRule.ID:          analyzers.SQLInjection,
	analyzers.CommandInjectionRule.ID:      analyzers.CommandInjection,
	analyzers.PathTraversalRule.ID:         analyzers.PathTraversal,
	analyzers.SSRFRule.ID:                  analyzers.SSRF,
	analyzers.XSSRule.ID:                   analyzers.XSS,
	analyzers.LogInjectionRule.ID:          analyzers.LogInjection,
	analyzers.SMTPInjectionRule.ID:         analyzers.SMTPInjection,
	analyzers.SSTIRule.ID:                  analyzers.SSTI,
	analyzers.UnsafeDeserializationRule.ID: analyzers.UnsafeDeserialization,
	analyzers.OpenRedirectRule.ID:          analyzers.OpenRedirect,
	analyzers.FormParsingLimitRule.ID:      analyzers.FormParsingLimits,
}

// fastGosec runs gosec on the SSA form other linters use too, and gives its taint rules a call graph
// of the linted package. gosec builds one of every imported package, although only calls in the
// linted package can pass a value to its functions.
func fastGosec(settings *config.GoSecSettings) *analysis.Analyzer {
	var ruleFilters []rules.RuleFilter
	var analyzerFilters []analyzers.AnalyzerFilter
	if len(settings.Includes) > 0 {
		ruleFilters = append(ruleFilters, rules.NewRuleFilter(false, settings.Includes...))
		analyzerFilters = append(analyzerFilters, analyzers.NewAnalyzerFilter(false, settings.Includes...))
	}
	if len(settings.Excludes) > 0 {
		ruleFilters = append(ruleFilters, rules.NewRuleFilter(true, settings.Excludes...))
		analyzerFilters = append(analyzerFilters, analyzers.NewAnalyzerFilter(true, settings.Excludes...))
	}
	conf := gosecConfig(settings)
	ruleList := rules.Generate(false, ruleFilters...)
	analyzerList := analyzers.Generate(false, analyzerFilters...)
	return &analysis.Analyzer{
		Name:     "gosec",
		Doc:      "Inspects source code for security problems",
		Requires: []*analysis.Analyzer{buildssa.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			ssaResult := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA)
			graph := sync.OnceValue(func() *callgraph.Graph { return packageCallGraph(ssaResult) })
			definitions, suppressed := analyzerList.AnalyzersInfo()
			for id, taintConfig := range taintConfigs {
				if d, ok := definitions[id]; ok {
					d.Create = func(id, description string) *analysis.Analyzer {
						return taintAnalyzer(id, description, taintConfig(), ssaResult, graph)
					}
					definitions[id] = d
				}
			}
			g := gosec.NewAnalyzer(conf, true, false, false, 1, log.New(io.Discard, "", 0))
			g.LoadRules(ruleList.RulesInfo())
			g.LoadAnalyzers(definitions, suppressed)
			pkg := &packages.Package{Fset: pass.Fset, Syntax: pass.Files, Types: pass.Pkg, TypesInfo: pass.TypesInfo, TypesSizes: pass.TypesSizes}
			g.CheckRules(pkg)
			g.CheckAnalyzersWithSSA(pkg, ssaResult)
			found, _, _ := g.Report()
			return gosecIssues(found)
		},
	}
}

func taintAnalyzer(id, description string, conf taint.Config, ssaResult *buildssa.SSA, graph func() *callgraph.Graph) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: id,
		Doc:  description,
		Run: func(pass *analysis.Pass) (any, error) {
			if len(ssaResult.SrcFuncs) == 0 {
				return nil, nil
			}
			a := taint.New(&conf)
			a.SetCallGraph(graph())
			var issues []*issue.Issue
			for _, r := range a.Analyze(ssaResult.Pkg.Prog, ssaResult.SrcFuncs) {
				pos := pass.Fset.PositionFor(r.SinkPos, false)
				issues = append(issues, &issue.Issue{
					RuleID: id, What: description, Severity: issue.High, Confidence: issue.High,
					File: pos.Filename, Line: strconv.Itoa(pos.Line), Col: strconv.Itoa(pos.Column),
				})
			}
			return issues, nil
		},
	}
}

// packageCallGraph is the part of cha.CallGraph with the calls between functions of the package.
func packageCallGraph(ssaResult *buildssa.SSA) *callgraph.Graph {
	pkg := ssaResult.Pkg
	funcs := map[*ssa.Function]bool{}
	var add func(f *ssa.Function)
	add = func(f *ssa.Function) {
		if funcs[f] || f.Pkg != pkg && f.Synthetic == "" {
			return
		}
		funcs[f] = true
		var buf [10]*ssa.Value
		for _, b := range f.Blocks {
			for _, instr := range b.Instrs {
				for _, op := range instr.Operands(buf[:0]) {
					if f, ok := (*op).(*ssa.Function); ok {
						add(f)
					}
				}
			}
		}
	}
	addMethods := func(t types.Type) {
		for sel := range pkg.Prog.MethodSets.MethodSet(t).Methods() {
			if sel.Obj().(*types.Func).Signature().TypeParams() == nil {
				add(pkg.Prog.MethodValue(sel))
			}
		}
	}
	for _, f := range ssaResult.SrcFuncs {
		add(f)
	}
	for name, member := range pkg.Members {
		switch member := member.(type) {
		case *ssa.Function:
			add(member)
		case *ssa.Type:
			named, ok := member.Type().(*types.Named)
			if ok && token.IsExported(name) && named.TypeParams() == nil && !types.IsInterface(named) {
				addMethods(named)
				addMethods(types.NewPointer(named))
			}
		}
	}
	for _, t := range pkg.Prog.RuntimeTypes() {
		elem := t
		if p, ok := t.(*types.Pointer); ok {
			elem = p.Elem()
		}
		if named, ok := elem.(*types.Named); ok && named.Obj().Pkg() == pkg.Pkg && !types.IsInterface(t) {
			addMethods(t)
		}
	}

	graph := callgraph.New(nil)
	callees := calleesWithin(funcs)
	for f := range funcs {
		caller := graph.CreateNode(f)
		for _, b := range f.Blocks {
			for _, instr := range b.Instrs {
				if site, ok := instr.(ssa.CallInstruction); ok {
					for _, callee := range callees(site) {
						if funcs[callee] {
							callgraph.AddEdge(caller, site, graph.CreateNode(callee))
						}
					}
				}
			}
		}
	}
	return graph
}

func gosecIssues(found []*issue.Issue) ([]*result.Issue, error) {
	issues := make([]*result.Issue, 0, len(found))
	for _, i := range found {
		is := &result.Issue{FromLinter: "gosec", Text: i.RuleID + ": " + i.What, Severity: strings.ToLower(i.Severity.String())}
		from, to, isRange := strings.Cut(i.Line, "-")
		line, err := strconv.Atoi(from)
		if err != nil {
			return nil, err
		}
		if isRange {
			last, err := strconv.Atoi(to)
			if err != nil {
				return nil, err
			}
			is.LineRange = &result.Range{From: line, To: last}
		}
		column, err := strconv.Atoi(i.Col)
		if err != nil {
			return nil, err
		}
		is.Pos = token.Position{Filename: i.File, Line: line, Column: column}
		issues = append(issues, is)
	}
	return issues, nil
}

// fastWastedassign reports what github.com/sanposhiho/wastedassign reports. That implementation
// creates the SSA form of every transitive import for every package, and copies the rest of the
// block for every instruction.
func fastWastedassign() *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: "wastedassign",
		Doc:  "Finds assignments to local variables that are never read.",
		Run: func(pass *analysis.Pass) (any, error) {
			prog := ssa.NewProgram(pass.Fset, ssa.NaiveForm)
			for _, p := range pass.Pkg.Imports() {
				prog.CreatePackage(p, nil, nil, true)
			}
			pkg := prog.CreatePackage(pass.Pkg, pass.Files, pass.TypesInfo, false)
			pkg.Build()
			for _, f := range pass.Files {
				typeSwitchLines := map[int]bool{}
				ast.Inspect(f, func(n ast.Node) bool {
					if n, ok := n.(*ast.TypeSwitchStmt); ok {
						typeSwitchLines[pass.Fset.Position(n.Pos()).Line] = true
					}
					return true
				})
				for _, decl := range f.Decls {
					if decl, ok := decl.(*ast.FuncDecl); ok && decl.Name.Name != "_" {
						reportWasted(pass, prog.FuncValue(pass.TypesInfo.Defs[decl.Name].(*types.Func)), typeSwitchLines)
					}
				}
			}
			return nil, nil
		},
	}
}

func reportWasted(pass *analysis.Pass, f *ssa.Function, skipLines map[int]bool) {
	for _, anon := range f.AnonFuncs {
		reportWasted(pass, anon, skipLines)
	}
	locals := map[ssa.Value]bool{}
	for _, l := range f.Locals {
		locals[l] = true
	}
	for _, b := range f.Blocks {
		for i, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok || !store.Pos().IsValid() || skipLines[pass.Fset.Position(store.Pos()).Line] {
				continue
			}
			for _, v := range []ssa.Value{store.Addr, store.Val} {
				if !locals[v] {
					continue
				}
				switch nextUse(b, i+1, v, map[*ssa.BasicBlock]int{b: 1}) {
				case overwritten:
					pass.Reportf(store.Pos(), "assigned to %s, but reassigned without using the value", v.(*ssa.Alloc).Comment)
				case unused:
					pass.Reportf(store.Pos(), "assigned to %s, but never used afterwards", v.(*ssa.Alloc).Comment)
				}
			}
		}
	}
}

type usage int

const (
	unused usage = iota
	overwritten
	read
)

// nextUse says what happens to local on the paths from b.Instrs[start:]. A read on any path wins.
func nextUse(b *ssa.BasicBlock, start int, local ssa.Value, visits map[*ssa.BasicBlock]int) usage {
	var buf [10]*ssa.Value
	for _, instr := range b.Instrs[start:] {
		for _, op := range instr.Operands(buf[:0]) {
			if *op != local {
				continue
			}
			if store, ok := instr.(*ssa.Store); ok && store.Addr == local {
				return overwritten
			}
			return read
		}
	}
	next := unused
	for _, s := range b.Succs {
		// Two visits, because the first one of the starting block skips the instructions before the store.
		if visits[s] == 2 {
			continue
		}
		visits[s]++
		next = max(next, nextUse(s, 0, local, visits))
		if next == read {
			break
		}
	}
	return next
}
