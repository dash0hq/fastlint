// SPDX-FileCopyrightText: Copyright 2026 Dash0 Inc.
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"cmp"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/objectpath"

	"github.com/golangci/golangci-lint/v2/pkg/goanalysis"
	"github.com/golangci/golangci-lint/v2/pkg/result"
)

// engine analyzes packages in two stages. The first type-checks a package and computes what its
// importers need: its declarations, as export data, and its facts. The second runs the linters. Only
// the first stage of a package waits for the first stage of its imports.
//
// Every import resolves to a types.Package read from that export data, also when the imported
// package is itself being linted, and facts cross package boundaries only in serialized form.
type engine struct {
	cache    diskCache
	root     string
	factSalt string
	lintSalt string
	owner    map[*analysis.Analyzer]string

	roots     map[*analysis.Analyzer]bool
	analyzers []*analysis.Analyzer // every analyzer, prerequisites first
	index     map[*analysis.Analyzer]int
	factOnly  []*analysis.Analyzer // the subset dependencies need

	nodes   []*node
	byID    map[string]*node
	byTypes sync.Map // *types.Package -> *node

	cpu      chan struct{}
	inFlight chan struct{}

	passMu   sync.Mutex
	passNode map[*analysis.Pass]*node

	lintedCount, factsCount atomic.Int64
}

type node struct {
	pkg     *packages.Package
	imports []*node
	lint    bool
	// fixed packages come from GOROOT or the module cache. Their path identifies their content, so
	// nothing is computed for them until a package that imports them has to be type-checked.
	fixed bool

	done     chan struct{} // closed when the fields below are set
	err      error
	key      string            // of everything the first stage depends on
	external string            // identifies every fixed package this one can see
	api      map[string]string // see apiHashes; nil for a fixed package

	interfaceOnce sync.Once
	interfaceErr  error

	cached  bool
	lintErr error
	issues  []*result.Issue

	exportOnce sync.Once
	export     *types.Package
	exportErr  error
	blob       packageInterface
	refs       map[string]*node // the packages the export data mentions, by path

	factsOnce []sync.Once
	facts     []map[factKey]analysis.Fact
}

// packageInterface is what importers need from a package.
type packageInterface struct {
	Export []byte
	Facts  map[string][]byte // analyzer name -> gob of []storedFact
}

type factKey struct {
	obj types.Object // nil for a package fact
	typ reflect.Type
}

type storedFact struct {
	Path string
	Fact analysis.Fact
}

func newEngine(pkgs []*packages.Package, roots []*analysis.Analyzer, cache diskCache, root, factSalt, lintSalt string) (*engine, error) {
	e := &engine{
		cache: cache, root: root, factSalt: factSalt, lintSalt: lintSalt,
		roots:    map[*analysis.Analyzer]bool{},
		cpu:      make(chan struct{}, runtime.GOMAXPROCS(0)),
		inFlight: make(chan struct{}, runtime.GOMAXPROCS(0)),
		passNode: map[*analysis.Pass]*node{},
		byID:     map[string]*node{},
	}
	seen := map[*analysis.Analyzer]bool{}
	names := map[string]bool{}
	var visit func(a *analysis.Analyzer) error
	visit = func(a *analysis.Analyzer) error {
		if seen[a] {
			return nil
		}
		seen[a] = true
		for _, r := range a.Requires {
			if err := visit(r); err != nil {
				return err
			}
		}
		if len(a.FactTypes) > 0 {
			if names[a.Name] {
				return fmt.Errorf("two analyzers with facts are called %s", a.Name)
			}
			names[a.Name] = true
			for _, f := range a.FactTypes {
				gob.Register(f)
			}
		}
		e.analyzers = append(e.analyzers, a)
		return nil
	}
	for _, a := range roots {
		e.roots[a] = true
		if err := visit(a); err != nil {
			return nil, err
		}
	}
	e.index = map[*analysis.Analyzer]int{}
	for i, a := range e.analyzers {
		e.index[a] = i
	}
	needed := map[*analysis.Analyzer]bool{}
	for _, a := range slices.Backward(e.analyzers) {
		if len(a.FactTypes) > 0 || needed[a] {
			needed[a] = true
			for _, r := range a.Requires {
				needed[r] = true
			}
		}
	}
	for _, a := range e.analyzers {
		if needed[a] {
			e.factOnly = append(e.factOnly, a)
		}
	}

	byPkg := map[*packages.Package]*node{}
	var add func(p *packages.Package) *node
	add = func(p *packages.Package) *node {
		if n := byPkg[p]; n != nil {
			return n
		}
		n := &node{
			pkg: p, done: make(chan struct{}),
			factsOnce: make([]sync.Once, len(e.analyzers)),
			facts:     make([]map[factKey]analysis.Fact, len(e.analyzers)),
		}
		byPkg[p] = n
		for _, path := range slices.Sorted(maps.Keys(p.Imports)) {
			n.imports = append(n.imports, add(p.Imports[path]))
		}
		e.nodes = append(e.nodes, n)
		e.byID[p.ID] = n
		return n
	}
	for _, p := range pkgs {
		add(p).lint = true
	}
	for _, n := range e.nodes {
		n.fixed = !n.lint && immutable(n.pkg)
	}
	return e, nil
}

func (e *engine) run() {
	var wg sync.WaitGroup
	for _, n := range e.nodes {
		wg.Go(func() {
			for _, d := range n.imports {
				<-d.done
			}
			e.process(n)
		})
	}
	wg.Wait()
}

// errDependency marks a package that was skipped because of an error reported for another one.
var errDependency = errors.New("dependency failed")

type compileError []packages.Error

func (e compileError) Error() string {
	lines := make([]string, len(e))
	for i, err := range e {
		lines[i] = err.Error()
	}
	return strings.Join(lines, "\n")
}

func (e *engine) process(n *node) {
	var run *analysisRun
	n.err = func() (err error) {
		for _, d := range n.imports {
			if d.err != nil {
				return errDependency
			}
		}
		if len(n.pkg.Errors) > 0 {
			return compileError(n.pkg.Errors)
		}
		var base string
		if err := e.withCPU(func() (err error) {
			base, err = e.baseKey(n)
			return err
		}); err != nil || n.fixed {
			n.key = base
			return err
		}
		var uses []use
		if e.cache.get(sum("uses", base), &uses) {
			if key, ok := e.keyWithUses(base, uses); ok && e.cache.get(sum("api", key), &n.api) {
				n.key = key
				return nil
			}
		}
		run, err = e.computeInterface(n, base)
		return err
	}()
	close(n.done)
	if n.lint && n.err == nil {
		n.lintErr = e.lintPackage(n, run)
	}
	if run != nil {
		run.release()
	}
}

func (e *engine) lintPackage(n *node, run *analysisRun) error {
	if e.cache.get(e.issuesKey(n), &n.issues) {
		n.cached = true
		return nil
	}
	e.lintedCount.Add(1)
	if run == nil {
		var err error
		if run, err = e.start(n); err != nil {
			return err
		}
		defer run.release()
	}
	if err := e.runAnalyzers(n, run, e.analyzers); err != nil {
		return err
	}
	for _, a := range e.analyzers {
		if e.roots[a] {
			act := run.actions[a]
			n.issues = append(n.issues, e.toIssues(n, a, act.diags)...)
			if issues, ok := act.result.([]*result.Issue); ok {
				n.issues = append(n.issues, issues...)
			}
		}
	}
	return nil
}

func (e *engine) issuesKey(n *node) string { return sum("issues", e.lintSalt, n.key) }

// computeInterface runs the first stage and stores its results. The returned run holds a slot.
func (e *engine) computeInterface(n *node, base string) (*analysisRun, error) {
	run, err := e.start(n)
	if err != nil {
		return nil, err
	}
	err = e.runAnalyzers(n, run, e.factOnly)
	if err == nil {
		err = e.withCPU(func() error { return e.storeInterface(n, run, base) })
	}
	if err != nil {
		run.release()
		return nil, err
	}
	if !n.lint {
		e.factsCount.Add(1)
	}
	return run, nil
}

// storeInterface also records which declarations of other packages n uses, and sets n.key and n.api.
func (e *engine) storeInterface(n *node, run *analysisRun, base string) error {
	uses, err := e.observe(run.unit)
	if err != nil {
		return err
	}
	if err := e.cache.put(sum("uses", base), uses); err != nil {
		return err
	}
	key, ok := e.keyWithUses(base, uses)
	if !ok {
		return fmt.Errorf("%s uses a package it does not import", n.pkg.ID)
	}
	n.key = key
	factTexts, err := e.putInterface(n, run)
	if err != nil {
		return err
	}
	n.api = apiHashes(run.types, factTexts)
	return e.cache.put(sum("api", key), n.api)
}

func (e *engine) putInterface(n *node, run *analysisRun) (factTexts map[string][]string, err error) {
	facts, factTexts, err := e.encodeFacts(run)
	if err != nil {
		return nil, err
	}
	export, err := exportShallow(n.pkg.Fset, run.types, nil)
	if err != nil {
		return nil, err
	}
	return factTexts, e.cache.put(sum("interface", n.key), packageInterface{export, facts})
}

// needInterface makes sure that the export data and facts of n and of everything it imports are in
// the cache. The caller must not hold a slot.
func (e *engine) needInterface(n *node) error {
	n.interfaceOnce.Do(func() {
		if n.pkg.PkgPath == "unsafe" {
			return
		}
		if n.interfaceErr = e.needImports(n); n.interfaceErr != nil || e.cache.has(sum("interface", n.key)) {
			return
		}
		run, err := e.start(n)
		if err != nil {
			n.interfaceErr = err
			return
		}
		defer run.release()
		if n.interfaceErr = e.runAnalyzers(n, run, e.factOnly); n.interfaceErr != nil {
			return
		}
		e.factsCount.Add(1)
		n.interfaceErr = e.withCPU(func() error {
			_, err := e.putInterface(n, run)
			return err
		})
	})
	return n.interfaceErr
}

func (e *engine) needImports(n *node) error {
	errs := make([]error, len(n.imports))
	var wg sync.WaitGroup
	for i, d := range n.imports {
		wg.Go(func() { errs[i] = e.needInterface(d) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (e *engine) withCPU(f func() error) error {
	e.cpu <- struct{}{}
	defer func() { <-e.cpu }()
	return f()
}

// finish saves the results of the packages linted in this run and returns every issue.
func (e *engine) finish() ([]*result.Issue, error) {
	var all []*result.Issue
	var errs []error
	seen := map[string]bool{} // a package and its test variant fail alike
	for _, n := range e.nodes {
		if err := cmp.Or(n.err, n.lintErr); err != nil {
			if text := err.Error(); !errors.Is(err, errDependency) && !seen[text] {
				seen[text] = true
				errs = append(errs, fmt.Errorf("%s:\n%w", n.pkg.PkgPath, err))
			}
			continue
		}
		if !n.lint {
			continue
		}
		if !n.cached {
			stored := make([]*result.Issue, len(n.issues))
			for i, is := range n.issues {
				c := *is
				c.Pos.Filename = e.rel(c.Pos.Filename)
				stored[i] = &c
			}
			if err := e.cache.put(e.issuesKey(n), stored); err != nil {
				return nil, err
			}
		}
		for _, i := range n.issues {
			i.Pos.Filename = e.abs(i.Pos.Filename)
			i.Pkg = n.pkg
		}
		all = append(all, n.issues...)
	}
	return all, errors.Join(errs...)
}

func (e *engine) rel(name string) string {
	if r, ok := strings.CutPrefix(name, e.root+string(filepath.Separator)); ok {
		return r
	}
	return name
}

func (e *engine) abs(name string) string {
	if filepath.IsAbs(name) || name == "" {
		return name
	}
	return filepath.Join(e.root, name)
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

type unit struct {
	files []*ast.File
	types *types.Package
	info  *types.Info

	// referenced lists the other packages whose objects the source mentions.
	referenced func() []*types.Package
}

func (e *engine) typecheck(n *node) (*unit, error) {
	u := &unit{files: make([]*ast.File, len(n.pkg.CompiledGoFiles))}
	errs := make([]error, len(u.files))
	var wg sync.WaitGroup
	for i, name := range n.pkg.CompiledGoFiles {
		wg.Go(func() {
			errs[i] = e.withCPU(func() (err error) {
				u.files[i], err = parser.ParseFile(n.pkg.Fset, name, nil, parser.ParseComments)
				return err
			})
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	u.info = &types.Info{
		Types:        map[ast.Expr]types.TypeAndValue{},
		Instances:    map[*ast.Ident]types.Instance{},
		Defs:         map[*ast.Ident]types.Object{},
		Uses:         map[*ast.Ident]types.Object{},
		Implicits:    map[ast.Node]types.Object{},
		Selections:   map[*ast.SelectorExpr]*types.Selection{},
		Scopes:       map[ast.Node]*types.Scope{},
		FileVersions: map[*ast.File]string{},
	}
	u.referenced = sync.OnceValue(func() []*types.Package {
		pkgs := map[*types.Package]bool{}
		for _, p := range u.types.Imports() {
			pkgs[p] = true
		}
		for _, obj := range u.info.Uses {
			if p := obj.Pkg(); p != nil {
				pkgs[p] = true
			}
		}
		delete(pkgs, u.types)
		return slices.Collect(maps.Keys(pkgs))
	})
	byPath := map[string]*node{}
	for i, path := range slices.Sorted(maps.Keys(n.pkg.Imports)) {
		byPath[path] = n.imports[i]
	}
	goVersion := runtime.Version()
	if n.pkg.Module != nil && n.pkg.Module.GoVersion != "" {
		goVersion = "go" + n.pkg.Module.GoVersion
	}
	var typeErrs compileError
	conf := &types.Config{
		Error: func(err error) {
			if err, ok := errors.AsType[types.Error](err); ok {
				typeErrs = append(typeErrs, packages.Error{Pos: err.Fset.Position(err.Pos).String(), Msg: err.Msg, Kind: packages.TypeError})
			}
		},
		GoVersion: goVersion,
		Sizes:     types.SizesFor(build.Default.Compiler, build.Default.GOARCH),
		Importer: importerFunc(func(path string) (*types.Package, error) {
			if path == "unsafe" {
				return types.Unsafe, nil
			}
			d := byPath[path]
			if d == nil {
				return nil, fmt.Errorf("unresolved import %q", path)
			}
			return e.loadExport(d)
		}),
	}
	err := e.withCPU(func() (err error) {
		u.types, err = conf.Check(n.pkg.PkgPath, n.pkg.Fset, u.files, u.info)
		return err
	})
	if len(typeErrs) > 0 {
		return nil, typeErrs
	}
	return u, err
}

// analysisRun is a type-checked package with the analyzer results so far.
type analysisRun struct {
	*unit
	actions map[*analysis.Analyzer]*action
	release func()
}

// start waits for a slot and type-checks n. The caller must release the run.
func (e *engine) start(n *node) (*analysisRun, error) {
	if err := e.needImports(n); err != nil {
		return nil, err
	}
	e.inFlight <- struct{}{}
	run := &analysisRun{actions: map[*analysis.Analyzer]*action{}}
	run.release = sync.OnceFunc(func() {
		// Reported issues keep their pass, which would keep the syntax trees of every package alive.
		for _, act := range run.actions {
			if act.pass != nil {
				*act.pass = analysis.Pass{}
			}
		}
		run.unit, run.actions = nil, nil
		<-e.inFlight
	})
	var err error
	if run.unit, err = e.typecheck(n); err != nil {
		run.release()
		return nil, err
	}
	return run, nil
}

type action struct {
	done   chan struct{}
	result any
	err    error
	facts  map[factKey]analysis.Fact
	diags  []analysis.Diagnostic
	pass   *analysis.Pass
}

// runAnalyzers runs the analyzers that have not run yet.
func (e *engine) runAnalyzers(n *node, run *analysisRun, analyzers []*analysis.Analyzer) error {
	var wg sync.WaitGroup
	var started []*analysis.Analyzer
	for _, a := range analyzers {
		if run.actions[a] == nil {
			run.actions[a] = &action{done: make(chan struct{}), facts: map[factKey]analysis.Fact{}}
			started = append(started, a)
		}
	}
	for _, a := range started {
		act := run.actions[a]
		wg.Go(func() {
			defer close(act.done)
			results := make(map[*analysis.Analyzer]any, len(a.Requires))
			for _, r := range a.Requires {
				dep := run.actions[r]
				<-dep.done
				if dep.err != nil {
					act.err = fmt.Errorf("prerequisite %s: %w", r.Name, dep.err)
					return
				}
				results[r] = dep.result
			}
			act.err = e.withCPU(func() error { return e.runAnalyzer(n, run.unit, e.index[a], a, act, results) })
		})
	}
	wg.Wait()
	var errs []error
	for _, a := range started {
		if err := run.actions[a].err; err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (e *engine) runAnalyzer(n *node, u *unit, index int, a *analysis.Analyzer, act *action, results map[*analysis.Analyzer]any) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v\n%s", p, debug.Stack())
		}
	}()
	module := &analysis.Module{}
	if m := n.pkg.Module; m != nil {
		module = &analysis.Module{Path: m.Path, Version: m.Version, GoVersion: m.GoVersion, Main: m.Main, Dir: m.Dir, GoMod: m.GoMod}
	}
	lookup := func(pkg *types.Package, key factKey, ptr analysis.Fact) bool {
		facts := act.facts
		if pkg != u.types {
			v, ok := e.byTypes.Load(pkg)
			if !ok {
				return false
			}
			facts = v.(*node).importedFacts(index, a)
		}
		f, ok := facts[key]
		if ok {
			reflect.ValueOf(ptr).Elem().Set(reflect.ValueOf(f).Elem())
		}
		return ok
	}
	pass := &analysis.Pass{
		Analyzer: a, Fset: n.pkg.Fset, Files: u.files,
		OtherFiles: n.pkg.OtherFiles, IgnoredFiles: n.pkg.IgnoredFiles,
		Pkg: u.types, TypesInfo: u.info, TypesSizes: n.pkg.TypesSizes,
		Module: module, ResultOf: results, ReadFile: os.ReadFile,
		Report: func(d analysis.Diagnostic) { act.diags = append(act.diags, d) },
		ImportObjectFact: func(obj types.Object, ptr analysis.Fact) bool {
			key := factKey{obj, reflect.TypeOf(ptr)}
			if obj.Pkg() == nil {
				return false
			}
			return lookup(obj.Pkg(), key, ptr)
		},
		ImportPackageFact: func(pkg *types.Package, ptr analysis.Fact) bool {
			return lookup(pkg, factKey{nil, reflect.TypeOf(ptr)}, ptr)
		},
		ExportObjectFact: func(obj types.Object, f analysis.Fact) {
			act.facts[factKey{obj, reflect.TypeOf(f)}] = f
		},
		ExportPackageFact: func(f analysis.Fact) {
			act.facts[factKey{nil, reflect.TypeOf(f)}] = f
		},
		AllObjectFacts: func() []analysis.ObjectFact {
			var all []analysis.ObjectFact
			for f := range e.visibleFacts(u, index, a, act) {
				if f.Object != nil {
					all = append(all, f.ObjectFact)
				}
			}
			return all
		},
		AllPackageFacts: func() []analysis.PackageFact {
			var all []analysis.PackageFact
			for f := range e.visibleFacts(u, index, a, act) {
				if f.Object == nil {
					all = append(all, analysis.PackageFact{Package: f.pkg, Fact: f.Fact})
				}
			}
			return all
		},
	}
	if n.lint {
		e.passMu.Lock()
		e.passNode[pass] = n
		e.passMu.Unlock()
	}
	act.pass = pass
	act.result, err = a.Run(pass)
	return err
}

type visibleFact struct {
	analysis.ObjectFact
	pkg *types.Package
}

// visibleFacts yields the facts of the packages u refers to, not of every transitive import:
// analyzers look facts up by an object they found in the source.
func (e *engine) visibleFacts(u *unit, index int, a *analysis.Analyzer, act *action) iter.Seq[visibleFact] {
	return func(yield func(visibleFact) bool) {
		for key, f := range act.facts {
			if !yield(visibleFact{analysis.ObjectFact{Object: key.obj, Fact: f}, u.types}) {
				return
			}
		}
		for _, pkg := range u.referenced() {
			v, ok := e.byTypes.Load(pkg)
			if !ok {
				continue
			}
			for key, f := range v.(*node).importedFacts(index, a) {
				if !yield(visibleFact{analysis.ObjectFact{Object: key.obj, Fact: f}, pkg}) {
					return
				}
			}
		}
	}
}

// encodeFacts serializes the facts importers can see. texts describes them for apiHashes, grouped by
// the package-level declaration they belong to, or "" for facts about the package.
func (e *engine) encodeFacts(run *analysisRun) (encoded map[string][]byte, texts map[string][]string, err error) {
	encoded, texts = map[string][]byte{}, map[string][]string{}
	var enc objectpath.Encoder
	for _, a := range e.factOnly {
		var facts []storedFact
		for key, fact := range run.actions[a].facts {
			path := ""
			if key.obj != nil {
				if key.obj.Pkg() != run.types || !visibleToImporters(key.obj) {
					continue
				}
				p, err := enc.For(key.obj)
				if err != nil {
					continue
				}
				path = string(p)
			}
			text, err := json.Marshal(fact)
			if err != nil {
				return nil, nil, fmt.Errorf("hash %T: %w", fact, err)
			}
			facts = append(facts, storedFact{path, fact})
			name, _, _ := strings.Cut(path, ".")
			texts[name] = append(texts[name], fmt.Sprintf("%s %s %T %s", a.Name, path, fact, text))
		}
		if len(facts) == 0 {
			continue
		}
		var buf bytes.Buffer
		if err := gob.NewEncoder(&buf).Encode(facts); err != nil {
			return nil, nil, err
		}
		encoded[a.Name] = buf.Bytes()
	}
	return encoded, texts, nil
}

func visibleToImporters(obj types.Object) bool {
	f, ok := obj.(*types.Func)
	return !ok || f.Exported() || f.Signature().Recv() != nil
}

// importedFacts decodes the facts analyzer a exported for n. The caller got hold of one of n's
// objects, so n's export data is loaded.
func (n *node) importedFacts(index int, a *analysis.Analyzer) map[factKey]analysis.Fact {
	n.factsOnce[index].Do(func() {
		b := n.blob.Facts[a.Name]
		if len(b) == 0 {
			return
		}
		var facts []storedFact
		if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&facts); err != nil && !errors.Is(err, io.EOF) {
			panic(fmt.Sprintf("decode %s facts of %s: %v", a.Name, n.pkg.ID, err))
		}
		m := make(map[factKey]analysis.Fact, len(facts))
		for _, f := range facts {
			key := factKey{typ: reflect.TypeOf(f.Fact)}
			if f.Path != "" {
				obj, err := objectpath.Object(n.export, objectpath.Path(f.Path))
				if err != nil {
					continue
				}
				key.obj = obj
			}
			m[key] = f.Fact
		}
		n.facts[index] = m
	})
	return n.facts[index]
}

// toIssues mirrors buildIssues in golangci-lint's pkg/goanalysis/runners.go.
func (e *engine) toIssues(n *node, a *analysis.Analyzer, diags []analysis.Diagnostic) []*result.Issue {
	linterName := e.owner[a]
	var issues []*result.Issue
	seen := map[string]bool{}
	for _, d := range diags {
		file := n.pkg.Fset.File(d.Pos)
		pos := goanalysis.GetFilePositionFor(n.pkg.Fset, d.Pos)
		id := fmt.Sprint(pos, d.Message)
		if seen[id] {
			continue
		}
		seen[id] = true
		text := d.Message
		if a.Name != linterName {
			text = a.Name + ": " + d.Message
		}
		var fixes []analysis.SuggestedFix
		for _, sf := range d.SuggestedFixes {
			if file == nil || !strings.HasSuffix(file.Name(), ".go") {
				continue
			}
			inFile := func(p token.Pos) bool { return int(p) >= file.Base() && int(p) <= file.Base()+file.Size() }
			fix := analysis.SuggestedFix{Message: sf.Message}
			for _, edit := range sf.TextEdits {
				end := edit.End
				if !end.IsValid() {
					end = edit.Pos
				}
				if !inFile(edit.Pos) || !inFile(end) {
					continue
				}
				fix.TextEdits = append(fix.TextEdits, analysis.TextEdit{
					Pos: token.Pos(file.Offset(edit.Pos)), End: token.Pos(file.Offset(end)), NewText: edit.NewText,
				})
			}
			fixes = append(fixes, fix)
		}
		issues = append(issues, &result.Issue{FromLinter: linterName, Text: text, Pos: pos, SuggestedFixes: fixes})
		for _, r := range d.Related {
			related := n.pkg.Fset.Position(r.Pos)
			if related.Filename != pos.Filename {
				related = pos
			}
			issues = append(issues, &result.Issue{
				FromLinter: linterName, Pos: related,
				Text: fmt.Sprintf("%s(related information): %s", a.Name, r.Message),
			})
		}
	}
	return issues
}
