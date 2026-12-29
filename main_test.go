// SPDX-FileCopyrightText: Copyright 2026 Dash0 Inc.
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/golangci/golangci-lint/v2/pkg/commands"
)

const runAs = "FASTLINT_TEST_RUN_AS"

// TestMain lets the tests run this binary as either linter, so both have the version in go.mod.
func TestMain(m *testing.M) {
	switch os.Getenv(runAs) {
	case "fastlint":
		main()
	case "golangci-lint":
		if err := commands.Execute(commands.BuildInfo{Version: "test"}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
	default:
		os.Exit(m.Run())
	}
}

const (
	pkgA = `package a

import "fmt"

type inner struct{ V int64 }

type impl struct {
	in inner
	F  int64
}

func (i *impl) In() inner { return i.in }

func New() *impl { return &impl{} }

func Old() int { fmt.Println("x"); return 1 }

func Logf(format string, args ...any) { fmt.Println(format, len(args)) }

func Calc(x int) int { fmt.Println(x); return x + 1 }

func N() int64 { return 4 }
`
	pkgB = `package b

import "example.com/m/a"

type Flags struct{ RawFlag bool }

func Use(f Flags) int {
	a.Calc(3)
	a.Logf("%d", "str")
	if f.RawFlag {
		return a.Old()
	}
	return int(a.N())
}

func Wrapf(format string, args ...any) { a.Logf(format, args...) }

func Field() int64 { return int64(a.New().F) }

func Inner() int64 { return int64(a.New().In().V) }
`
	pkgC = `package c

import "example.com/m/b"

func Use() {
	b.Wrapf("%d", "str")
}
`
	ignoredFile = `//go:build never

package c
`
)

type module struct {
	t   *testing.T
	dir string
}

func newModule(t *testing.T) *module {
	t.Helper()
	if testing.Short() {
		t.Skip("lints the standard library")
	}
	m := &module{t: t, dir: t.TempDir()}
	config, err := os.ReadFile(".golangci.yml")
	require.NoError(t, err)
	// Without the exclusions, every finding counts.
	exclusions := regexp.MustCompile(`(?s)\n  exclusions:\n.*?\nformatters:\n`)
	require.Regexp(t, exclusions, string(config))
	m.write(".golangci.yml", exclusions.ReplaceAllString(string(config), "\n  exclusions:\n    generated: disable\nformatters:\n"))
	rules, err := filepath.Glob("testdata/ruleguard/*.go")
	require.NoError(t, err)
	require.NotEmpty(t, rules)
	for _, rule := range rules {
		b, err := os.ReadFile(rule)
		require.NoError(t, err)
		m.write("testdata/ruleguard/"+filepath.Base(rule), string(b))
	}
	// The ruleguard rules import the DSL.
	gomod, err := os.ReadFile("go.mod")
	require.NoError(t, err)
	dsl := regexp.MustCompile(`github.com/quasilyte/go-ruleguard/dsl v\S+`).Find(gomod)
	require.NotNil(t, dsl)
	m.write("go.mod", "module example.com/m\n\ngo 1.27.0\n\nrequire "+string(dsl)+"\n")
	gosum, err := os.ReadFile("go.sum")
	require.NoError(t, err)
	m.write("go.sum", string(gosum))
	m.write("a/a.go", pkgA)
	m.write("b/b.go", pkgB)
	m.write("c/c.go", pkgC)
	m.write("c/never.go", ignoredFile)
	return m
}

func (m *module) write(name, content string) {
	m.t.Helper()
	path := filepath.Join(m.dir, name)
	require.NoError(m.t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(m.t, os.WriteFile(path, []byte(content), 0o600))
}

func (m *module) replace(name, from, to string) {
	m.t.Helper()
	b, err := os.ReadFile(filepath.Join(m.dir, name))
	require.NoError(m.t, err)
	require.Equal(m.t, 1, strings.Count(string(b), from), from)
	m.write(name, strings.Replace(string(b), from, to, 1))
}

type output struct {
	findings []string
	stderr   string
	code     int
}

func (m *module) run(as string, args ...string) output {
	m.t.Helper()
	exe, err := os.Executable()
	require.NoError(m.t, err)
	cmd := exec.Command(exe, args...)
	cmd.Dir = m.dir
	cmd.Env = append(os.Environ(), runAs+"="+as, "GOWORK=off",
		"FASTLINT_CACHE="+filepath.Join(m.dir, ".fastlint"), "GOLANGCI_LINT_CACHE="+filepath.Join(m.dir, ".golangci"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	if _, ok := errors.AsType[*exec.ExitError](err); err != nil && !ok {
		require.NoError(m.t, err)
	}
	var findings []string
	for line := range strings.Lines(stdout.String()) {
		if regexp.MustCompile(`^\S+\.go:\d+`).MatchString(line) {
			findings = append(findings, strings.TrimSpace(line))
		}
	}
	slices.Sort(findings)
	return output{findings, stderr.String(), cmd.ProcessState.ExitCode()}
}

func (m *module) golangci() output {
	m.t.Helper()
	return m.run("golangci-lint", "run", "--max-same-issues=0", "--max-issues-per-linter=0", "--uniq-by-line=false",
		"--output.text.print-issued-lines=false", "--output.text.colors=false")
}

// Every step runs on the cache the earlier steps left behind.
func TestMatchesGolangciLintAfterEveryEdit(t *testing.T) {
	m := newModule(t)
	steps := []struct {
		name     string
		edit     func()
		appears  string // a finding this step adds
		vanishes string // a finding this step removes
		relinted string
	}{
		{name: "first run", edit: func() {}, appears: "b/b.go:10:2: ruleguard: Call IsAllowed", relinted: "3 of 3"},
		{name: "nothing changed", edit: func() {}, relinted: "0 of 3"},
		{name: "comment", edit: func() { m.replace("a/a.go", "package a\n", "package a\n\n// note\n") }, relinted: "1 of 3"},
		{
			name:     "new exported function, which no importer uses yet",
			edit:     func() { m.replace("a/a.go", "func N()", "func Unused() {}\n\nfunc N()") },
			relinted: "1 of 3",
		},
		{
			name:    "deprecation notice",
			edit:    func() { m.replace("a/a.go", "func Old()", "// Old is old.\n//\n// Deprecated: use N.\nfunc Old()") },
			appears: "b/b.go:11:10: SA1019", relinted: "2 of 3",
		},
		{
			name:    "body turns Logf into a printf wrapper, seen by c through b",
			edit:    func() { m.replace("a/a.go", "fmt.Println(format, len(args))", "fmt.Printf(format, args...)") },
			appears: "c/c.go:6:11: printf", relinted: "3 of 3",
		},
		{
			name:    "body becomes pure",
			edit:    func() { m.replace("a/a.go", "fmt.Println(x); return x + 1", "return x + 1") },
			appears: "b/b.go:8:2: SA4017", relinted: "2 of 3",
		},
		{
			name:    "signature",
			edit:    func() { m.replace("a/a.go", "func N() int64", "func N() int") },
			appears: "b/b.go:13:12: unnecessary conversion", relinted: "2 of 3",
		},
		{
			name:     "field of an unexported type",
			edit:     func() { m.replace("a/a.go", "F  int64", "F  int32") },
			vanishes: "b/b.go:18:", relinted: "2 of 3",
		},
		{
			name:     "field of an unexported type behind a method",
			edit:     func() { m.replace("a/a.go", "V int64", "V int32") },
			vanishes: "b/b.go:20:", relinted: "2 of 3",
		},
		{
			name:    "file excluded by build constraints",
			edit:    func() { m.write("c/never.go", ignoredFile+"\n//go:build other\n") },
			appears: "c/never.go:5:1: buildtag", relinted: "1 of 3",
		},
		{
			name: "ruleguard rule",
			edit: func() {
				m.replace("testdata/ruleguard/flag.go", "Call IsAllowed", "Changed message")
				// golangci-lint's own cache ignores changes to rule files.
				require.NoError(t, os.RemoveAll(filepath.Join(m.dir, ".golangci")))
			},
			appears: "b/b.go:10:2: ruleguard: Changed message", vanishes: "ruleguard: Call IsAllowed", relinted: "3 of 3",
		},
		{
			name: "linter settings",
			edit: func() {
				m.replace(".golangci.yml", "    perfsprint:\n", "    gocyclo:\n      min-complexity: 1\n    perfsprint:\n")
			},
			appears: "b/b.go:7:1: cyclomatic complexity 2", relinted: "3 of 3",
		},
	}
	var before []string
	for _, step := range steps {
		step.edit()
		want, got := m.golangci(), m.run("fastlint", "--plain", "-v")
		require.Equal(t, want.findings, got.findings, "%s\n%s", step.name, got.stderr)
		require.Equal(t, want.code, got.code, step.name)
		has := func(findings []string, text string) bool {
			return slices.ContainsFunc(findings, func(f string) bool { return strings.Contains(f, text) })
		}
		if step.appears != "" {
			require.False(t, has(before, step.appears), step.name)
			require.True(t, has(got.findings, step.appears), "%s: %s", step.name, strings.Join(got.findings, "\n"))
		}
		if step.vanishes != "" {
			require.True(t, has(before, step.vanishes), "%s: %s", step.name, strings.Join(before, "\n"))
			require.False(t, has(got.findings, step.vanishes), step.name)
		}
		require.Contains(t, got.stderr, step.relinted+" packages linted", step.name)
		before = got.findings
	}
}

// b sees the edited declarations of z only through a, and c sees them through b or a dot import.
func TestIndirectUsesAreRelinted(t *testing.T) {
	m := newModule(t)
	m.write("z/z.go", `package z

type Base struct{ P int64 }

type Inner[T any] struct{ V T }

type hidden struct{ H int64 }

type Doer interface{ Do() int64 }

const K = 3

var Table = map[string]hidden{}
`)
	m.write("a/a.go", `package a

import "example.com/m/z"

type Num = int64

type S struct{ z.Base }

type Box[T any] struct{ In z.Inner[T] }

type D interface{ z.Doer }

func NewBox() Box[Num] { return Box[Num]{} }

var T = z.Table

const Width = z.K

func Close() error { return nil }
`)
	m.write("b/b.go", `package b

import "example.com/m/a"

func Promoted(s a.S) int64 { return int64(s.P) }

func Generic() int64 { return int64(a.NewBox().In.V) }

func Embedded(d a.D) int64 { return int64(d.Do()) }

func Hidden() int64 { return int64(a.T["x"].H) }

func Shift(x int8) int8 { return x << a.Width }
`)
	m.write("c/c.go", `package c

import . "example.com/m/a"

func Drop() { Close() }
`)
	lint := func(name string) []string {
		out := m.run("fastlint", "--plain")
		require.Less(t, out.code, 3, "%s: %s", name, out.stderr)
		return out.findings
	}
	before := lint("start")
	for _, edit := range []struct{ name, file, from, to string }{
		{"promoted field", "z/z.go", "P int64", "P int32"},
		{"alias behind a generic type", "a/a.go", "Num = int64", "Num = int32"},
		{"method of an embedded interface", "z/z.go", "Do() int64", "Do() int32"},
		{"field of an unexported type", "z/z.go", "H int64", "H int32"},
		{"constant behind a constant", "z/z.go", "K = 3", "K = 9"},
		{"dot-imported function", "a/a.go", "Close() error { return nil }", "Close() int { return 0 }"},
	} {
		m.replace(edit.file, edit.from, edit.to)
		incremental := lint(edit.name)
		cache := filepath.Join(m.dir, ".fastlint")
		require.NoError(t, os.Rename(cache, cache+".kept"))
		require.Equal(t, lint(edit.name), incremental, edit.name)
		require.NotEqual(t, before, incremental, edit.name)
		require.NoError(t, os.RemoveAll(cache))
		require.NoError(t, os.Rename(cache+".kept", cache))
		before = incremental
	}
}

// The exported form of outer.T names ext, which outer reaches only through mid's alias of res.R.
func TestExportMentionsPackageBehindAlias(t *testing.T) {
	m := newModule(t)
	m.write("ext/ext.go", "package ext\n\ntype E struct{ V int64 }\n")
	m.write("res/res.go", "package res\n\nimport \"example.com/m/ext\"\n\ntype R struct{ X ext.E }\n")
	m.write("mid/mid.go", "package mid\n\nimport \"example.com/m/res\"\n\ntype M = res.R\n")
	m.write("outer/outer.go", "package outer\n\nimport \"example.com/m/mid\"\n\ntype T mid.M\n")
	m.write("user/user.go", "package user\n\nimport \"example.com/m/outer\"\n\nfunc V(t outer.T) int64 { return int64(t.X.V) }\n")
	want, got := m.golangci(), m.run("fastlint", "--plain")
	require.Equal(t, want.findings, got.findings, got.stderr)
	require.Contains(t, strings.Join(got.findings, "\n"), "user/user.go:5:39: unnecessary conversion")
}

func TestFixMatchesGolangciLint(t *testing.T) {
	const source = "package d\n\nimport (\n\t\"fmt\"\n\t\"example.com/m/a\"\n)\n\n" +
		"// D will reci" + "eve nothing.\nfunc D()  { fmt.Println(a.N()) }\n"
	fixed := map[string]string{}
	for _, as := range []string{"golangci-lint", "fastlint"} {
		m := newModule(t)
		m.write("d/d.go", source)
		args := []string{"--fix", "./d"}
		if as == "golangci-lint" {
			args = append([]string{"run"}, args...)
		} else {
			// The fixes then come from the cache.
			require.Equal(t, 1, m.run(as, "./d").code)
		}
		out := m.run(as, args...)
		b, err := os.ReadFile(filepath.Join(m.dir, "d/d.go"))
		require.NoError(t, err)
		require.Equal(t, 0, out.code, "%s: %s %s", as, out.findings, out.stderr)
		fixed[as] = string(b)
	}
	require.Contains(t, fixed["fastlint"], "receive nothing")
	require.Equal(t, fixed["golangci-lint"], fixed["fastlint"])
}

func TestCompileErrorFailsOnceAndRecovers(t *testing.T) {
	m := newModule(t)
	m.replace("a/a.go", "return 4", "return undefinedName")
	out := m.run("fastlint", "--plain")
	require.Equal(t, 3, out.code)
	require.Equal(t, 1, strings.Count(out.stderr, "undefined: undefinedName"), out.stderr)
	require.NotContains(t, out.stderr, "example.com/m/b")

	m.replace("a/a.go", "return undefinedName", "return 4")
	require.Equal(t, m.golangci().findings, m.run("fastlint", "--plain").findings)
}

func TestTrimDeletesOnlyUnreadEntries(t *testing.T) {
	t.Parallel()
	c, err := openCache(t.TempDir())
	require.NoError(t, err)
	old := time.Now().Add(-entryMaxAge - time.Hour)
	for _, key := range []string{"unread", "read"} {
		require.NoError(t, c.put(key, key))
		require.NoError(t, c.root.Chtimes(cachePath(key), old, old))
	}
	var v string
	require.True(t, c.get("read", &v))
	require.NoError(t, c.trim())
	require.True(t, c.get("read", &v))
	require.False(t, c.get("unread", &v))
}
