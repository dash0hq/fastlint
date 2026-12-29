// SPDX-FileCopyrightText: Copyright 2026 Dash0 Inc.
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/types"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"
)

func sum(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d %s\n", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// immutable reports whether the package comes from GOROOT, whose version is in the salt, or from
// the module cache, whose paths contain the version.
func immutable(p *packages.Package) bool {
	m := p.Module
	if m != nil && m.Replace != nil {
		m = m.Replace
	}
	return m == nil || m.Version != ""
}

// baseKey covers everything the result for n depends on, except the declarations and facts it uses
// from packages that are not fixed. It also sets n.external.
func (e *engine) baseKey(n *node) (string, error) {
	external := sha256.New()
	for _, d := range n.imports {
		fmt.Fprintln(external, d.external)
	}
	h := sha256.New()
	fmt.Fprintln(h, e.factSalt, n.pkg.ID, n.pkg.Name)
	h.Write(external.Sum(nil))
	if n.pkg.Module != nil {
		fmt.Fprintln(h, n.pkg.Module.GoVersion)
	}
	for _, d := range n.imports {
		fmt.Fprintln(h, d.pkg.ID)
	}
	files := n.pkg.CompiledGoFiles
	if n.lint {
		// vet checks assembly files and the build constraints of excluded files.
		files = slices.Concat(files, n.pkg.OtherFiles, n.pkg.IgnoredFiles)
	}
	for _, name := range files {
		fmt.Fprintln(h, e.rel(name))
		if n.fixed {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			return "", err
		}
		s := sha256.Sum256(b)
		h.Write(s[:])
	}
	key := hex.EncodeToString(h.Sum(nil))
	if n.fixed {
		n.external = key
	} else {
		n.external = hex.EncodeToString(external.Sum(nil))
	}
	return key, nil
}

// use lists the package-level declarations of one package that another package depends on.
type use struct {
	ID    string
	Names []string
}

const (
	wholePackage  = "*" // every declaration
	packageItself = ""  // its name and the facts about it
)

// keyWithUses extends base with the current state of the declarations in uses. It returns false when
// n no longer imports one of the packages.
func (e *engine) keyWithUses(base string, uses []use) (string, bool) {
	h := sha256.New()
	fmt.Fprintln(h, base)
	for _, u := range uses {
		d := e.byID[u.ID]
		if d == nil {
			return "", false
		}
		select {
		case <-d.done: // always, if n imports it
		default:
			return "", false
		}
		for _, name := range u.Names {
			fmt.Fprintln(h, u.ID, name, d.api[name])
		}
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// apiHashes identifies what importers can see of each package-level declaration: its type, its
// methods, its constant value and the facts about it. It ignores function bodies and positions, so
// most edits change no hash. A hash covers other declarations by name only; observe follows them.
func apiHashes(pkg *types.Package, facts map[string][]string) map[string]string {
	hash := func(texts []string) string {
		slices.Sort(texts)
		return sum(texts...)[:16]
	}
	qual := func(p *types.Package) string { return p.Path() }
	api := map[string]string{packageItself: hash(append(facts[packageItself], pkg.Name()))}
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		texts := append([]string{types.ObjectString(obj, qual)}, facts[name]...)
		switch obj := obj.(type) {
		case *types.Const:
			texts = append(texts, obj.Val().ExactString())
		case *types.TypeName:
			if named, ok := obj.Type().(*types.Named); ok && !obj.IsAlias() {
				for m := range named.Methods() {
					texts = append(texts, types.ObjectString(m, qual))
				}
			}
		}
		api[name] = hash(texts)
	}
	all := make([]string, 0, len(api))
	for name, h := range api {
		all = append(all, name+" "+h)
	}
	api[wholePackage] = hash(all)
	return api
}

// observer collects the declarations a package depends on, following types into their definitions.
type observer struct {
	e     *engine
	self  *types.Package
	names map[*node]map[string]bool
	seen  map[types.Type]bool
	err   error
}

func (e *engine) observe(u *unit) ([]use, error) {
	o := &observer{e: e, self: u.types, names: map[*node]map[string]bool{}, seen: map[types.Type]bool{}}
	for _, p := range u.types.Imports() {
		o.note(p, packageItself)
	}
	for _, f := range u.files {
		for _, spec := range f.Imports {
			if spec.Name != nil && spec.Name.Name == "." {
				o.note(u.info.PkgNameOf(spec).Imported(), wholePackage)
			}
		}
	}
	for _, obj := range u.info.Uses {
		o.object(obj)
	}
	for _, obj := range u.info.Defs {
		if obj != nil {
			o.walk(obj.Type())
		}
	}
	for _, tv := range u.info.Types {
		o.walk(tv.Type)
	}
	uses := make([]use, 0, len(o.names))
	for d, names := range o.names {
		uses = append(uses, use{d.pkg.ID, slices.Sorted(maps.Keys(names))})
	}
	slices.SortFunc(uses, func(a, b use) int { return strings.Compare(a.ID, b.ID) })
	return uses, o.err
}

func (o *observer) note(pkg *types.Package, name string) {
	if pkg == nil || pkg == o.self || pkg == types.Unsafe {
		return
	}
	v, ok := o.e.byTypes.Load(pkg)
	if !ok {
		o.err = fmt.Errorf("package %s did not come from the importer", pkg.Path())
		return
	}
	d := v.(*node)
	if d.fixed {
		return
	}
	if o.names[d] == nil {
		o.names[d] = map[string]bool{packageItself: true}
	}
	o.names[d][name] = true
}

func (o *observer) object(obj types.Object) {
	if pkg := obj.Pkg(); pkg != nil && pkg != o.self && pkg.Scope().Lookup(obj.Name()) == obj {
		o.note(pkg, obj.Name())
	}
	if _, ok := obj.(*types.PkgName); !ok {
		o.walk(obj.Type())
	}
}

func (o *observer) walk(t types.Type) {
	if t == nil || o.seen[t] {
		return
	}
	o.seen[t] = true
	switch t := t.(type) {
	case *types.Alias:
		o.object(t.Obj())
		for a := range t.TypeArgs().Types() {
			o.walk(a)
		}
		o.walk(t.Origin().Rhs())
		o.walk(types.Unalias(t))
	case *types.Named:
		for a := range t.TypeArgs().Types() {
			o.walk(a)
		}
		if t.Origin() != t {
			o.walk(t.Origin())
			return
		}
		o.object(t.Obj())
		if v, ok := o.e.byTypes.Load(t.Obj().Pkg()); ok && v.(*node).fixed {
			return // fixed packages only refer to other fixed packages
		}
		o.typeParams(t.TypeParams())
		o.walk(t.Underlying())
		for m := range t.Methods() {
			o.walk(m.Type())
		}
	case *types.Pointer:
		o.walk(t.Elem())
	case *types.Slice:
		o.walk(t.Elem())
	case *types.Array:
		o.walk(t.Elem())
	case *types.Chan:
		o.walk(t.Elem())
	case *types.Map:
		o.walk(t.Key())
		o.walk(t.Elem())
	case *types.Tuple:
		for v := range t.Variables() {
			o.walk(v.Type())
		}
	case *types.Signature:
		if r := t.Recv(); r != nil {
			o.walk(r.Type())
		}
		o.typeParams(t.TypeParams())
		o.walk(t.Params())
		o.walk(t.Results())
	case *types.Struct:
		for f := range t.Fields() {
			o.walk(f.Type())
		}
	case *types.Interface:
		for m := range t.ExplicitMethods() {
			o.walk(m.Type())
		}
		for embedded := range t.EmbeddedTypes() {
			o.walk(embedded)
		}
	case *types.Union:
		for term := range t.Terms() {
			o.walk(term.Type())
		}
	case *types.TypeParam:
		o.walk(t.Constraint())
	}
}

func (o *observer) typeParams(list *types.TypeParamList) {
	for p := range list.TypeParams() {
		o.walk(p)
	}
}

func (e *engine) loadExport(n *node) (*types.Package, error) {
	n.exportOnce.Do(func() {
		if n.pkg.PkgPath == "unsafe" {
			n.export = types.Unsafe
			return
		}
		n.export, n.exportErr = e.readExport(n)
		if n.exportErr == nil {
			e.byTypes.Store(n.export, n)
		}
	})
	return n.export, n.exportErr
}

func (e *engine) readExport(n *node) (*types.Package, error) {
	if !e.cache.get(sum("interface", n.key), &n.blob) {
		return nil, fmt.Errorf("the cache entry for %s disappeared", n.pkg.ID)
	}
	n.refs = map[string]*node{}
	getPackages := func(items []exportItem) error {
		for i := range items {
			item := &items[i]
			if item.Path == n.pkg.PkgPath {
				item.Pkg = types.NewPackage(item.Path, item.Name)
				continue
			}
			d, err := e.resolve(n, item.Path)
			if err != nil {
				return err
			}
			n.refs[item.Path] = d
			if item.Pkg, err = e.loadExport(d); err != nil {
				return err
			}
		}
		return nil
	}
	report := func(format string, args ...any) { fmt.Fprintf(io.Discard, format, args...) }
	pkg, err := importShallow(n.pkg.Fset, getPackages, n.blob.Export, n.pkg.PkgPath, report)
	n.blob.Export = nil
	return pkg, err
}

// resolve finds the package that n's export data calls path. n can only mention a package it
// imports or one it reaches from there through what each package's export data mentions.
func (e *engine) resolve(n *node, path string) (*node, error) {
	queue := slices.Clone(n.imports)
	seen := map[*node]bool{}
	for _, d := range queue {
		if d.pkg.PkgPath == path {
			return d, nil
		}
	}
	for i := 0; i < len(queue); i++ {
		d := queue[i]
		if seen[d] {
			continue
		}
		seen[d] = true
		if _, err := e.loadExport(d); err != nil {
			return nil, err
		}
		if r := d.refs[path]; r != nil {
			return r, nil
		}
		queue = slices.AppendSeq(queue, maps.Values(d.refs))
	}
	return nil, fmt.Errorf("the export data of %s mentions %s, which it does not import", n.pkg.ID, path)
}
