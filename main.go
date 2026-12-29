// SPDX-FileCopyrightText: Copyright 2026 Dash0 Inc.
// SPDX-License-Identifier: GPL-3.0-only

// Command fastlint runs the linters configured in .golangci.yml with a faster driver than
// golangci-lint's. The linters, the config format and the issue filtering are golangci-lint's own.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"time"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/packages"

	"github.com/golangci/golangci-lint/v2/pkg/config"
	"github.com/golangci/golangci-lint/v2/pkg/exitcodes"
	"github.com/golangci/golangci-lint/v2/pkg/fsutils"
	"github.com/golangci/golangci-lint/v2/pkg/goanalysis"
	"github.com/golangci/golangci-lint/v2/pkg/goanalysis/load"
	"github.com/golangci/golangci-lint/v2/pkg/goutil"
	"github.com/golangci/golangci-lint/v2/pkg/lint"
	"github.com/golangci/golangci-lint/v2/pkg/lint/linter"
	"github.com/golangci/golangci-lint/v2/pkg/lint/lintersdb"
	"github.com/golangci/golangci-lint/v2/pkg/logutils"
	"github.com/golangci/golangci-lint/v2/pkg/printers"
	"github.com/golangci/golangci-lint/v2/pkg/report"
	"github.com/golangci/golangci-lint/v2/pkg/result"
)

func main() {
	code, err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fastlint:", err)
		os.Exit(3)
	}
	os.Exit(code)
}

type options struct {
	flags      *pflag.FlagSet
	configPath string
	buildTags  []string
	plain      bool
	fix        bool
	verbose    bool
	version    bool
}

func parseFlags(args []string) (*options, error) {
	o := &options{flags: pflag.NewFlagSet("fastlint", pflag.ExitOnError)}
	o.flags.StringSliceVar(&o.buildTags, "build-tags", nil, "build tags")
	o.flags.StringVarP(&o.configPath, "config", "c", "", "config file (default: search upwards for .golangci.yml)")
	o.flags.BoolVar(&o.plain, "plain", false, "print one uncolored line for every issue, without source lines")
	o.flags.BoolVar(&o.fix, "fix", false, "apply the fixes linters suggest, and format")
	o.flags.BoolVarP(&o.verbose, "verbose", "v", false, "print timings")
	o.flags.BoolVar(&o.version, "version", false, "print the versions of fastlint and of golangci-lint, and exit")
	return o, o.flags.Parse(args)
}

func (o *options) loadConfig(logger logutils.Log) (*config.Config, error) {
	v := viper.New()
	v.Set("issues.max-issues-per-linter", 0)
	v.Set("issues.max-same-issues", 0)
	// golangci-lint sets these through flag defaults, not config.NewDefault.
	v.SetDefault("run.tests", true)
	v.SetDefault("run.issues-exit-code", exitcodes.IssuesFound)
	v.SetDefault("issues.uniq-by-line", true)
	v.SetDefault("linters.default", config.GroupStandard)
	v.SetDefault("output.formats.text.print-linter-name", true)
	v.SetDefault("output.formats.text.print-issued-lines", true)
	v.SetDefault("output.formats.text.colors", true)
	if o.plain {
		v.Set("issues.uniq-by-line", false)
		v.Set("output.formats.text.print-issued-lines", false)
		v.Set("output.formats.text.colors", false)
	}
	v.Set("issues.fix", o.fix)
	if len(o.buildTags) > 0 {
		v.Set("run.build-tags", o.buildTags)
	}
	cfg := config.NewDefault()
	loader := config.NewLintersLoader(logger, v, o.flags, config.LoaderOptions{Config: o.configPath}, cfg, o.flags.Args())
	if err := loader.Load(config.LoadOptions{Validation: true}); err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	return cfg, nil
}

// version is set by the release build.
var version = "dev"

func printVersion() error {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return errors.New("no build information")
	}
	for _, d := range info.Deps {
		if d.Path == "github.com/golangci/golangci-lint/v2" {
			fmt.Printf("fastlint %s, golangci-lint %s\n", version, d.Version)
			return nil
		}
	}
	return errors.New("no golangci-lint version in the build information")
}

func cacheDir() (string, error) {
	if dir := os.Getenv("FASTLINT_CACHE"); dir != "" {
		return dir, nil
	}
	base, err := os.UserCacheDir()
	return filepath.Join(base, "fastlint"), err
}

func run() (int, error) {
	opts, err := parseFlags(os.Args[1:])
	if err != nil {
		return 0, err
	}
	if opts.version {
		return 0, printVersion()
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(400)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(6 << 30) // 6 GiB; beyond it, the collector runs more often
	}
	dir, err := cacheDir()
	if err != nil {
		return 0, err
	}
	cache, err := openCache(dir)
	if err != nil {
		return 0, err
	}

	logger := logutils.NewStderrLog("")
	logger.SetLevel(logutils.LogLevelWarn)
	// Some linters print debugging output.
	stdout, stderr := os.Stdout, os.Stderr
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return 0, err
	}
	os.Stdout, os.Stderr = devNull, devNull
	defer func() { os.Stdout, os.Stderr = stdout, stderr }()
	log.SetOutput(io.Discard)
	start := time.Now()
	stage := func(name string) {
		if opts.verbose {
			fmt.Fprintf(stderr, "%7.2fs %s\n", time.Since(start).Seconds(), name)
		}
	}

	cfg, err := opts.loadConfig(logger)
	if err != nil {
		return 0, err
	}
	rules, err := takeRuleguard(cfg)
	if err != nil {
		return 0, err
	}
	db, err := lintersdb.NewManager(logger, cfg, lintersdb.NewLinterBuilder())
	if err != nil {
		return 0, err
	}
	goenv := goutil.NewEnv(logger)
	if err := goenv.Discover(context.Background()); err != nil {
		return 0, err
	}
	stage("config loaded")

	lintCtx, linters, err := loadPackages(cfg, logger, db, goenv, opts.flags.Args())
	if err != nil {
		return 0, err
	}
	stage(fmt.Sprintf("%d packages loaded", len(lintCtx.Packages)))

	issues, summary, err := analyze(lintCtx, linters, rules, cache, goenv)
	if err != nil {
		return 0, err
	}
	stage("analysis done: " + summary)
	if err := cache.trim(); err != nil {
		return 0, fmt.Errorf("trim cache: %w", err)
	}

	fileCache := fsutils.NewFileCache()
	runner, err := lint.NewRunner(logger, cfg, goenv, fsutils.NewLineCache(fileCache), fileCache, db, lintCtx)
	if err != nil {
		return 0, err
	}
	for _, p := range runner.Processors {
		if issues, err = p.Process(issues); err != nil {
			return 0, fmt.Errorf("%s: %w", p.Name(), err)
		}
		p.Finish()
	}
	os.Stdout = stdout
	printer, err := printers.NewPrinter(logger, &cfg.Output.Formats, &report.Data{}, cfg.GetBasePath())
	if err != nil {
		return 0, err
	}
	if err := printer.Print(issues); err != nil {
		return 0, err
	}
	fmt.Fprintf(stdout, "%d issues.\n", len(issues))
	stage("done")
	if len(issues) > 0 {
		return cfg.Run.ExitCodeIfIssuesFound, nil
	}
	return 0, nil
}

func loadPackages(
	cfg *config.Config, logger logutils.Log, db *lintersdb.Manager, goenv *goutil.Env, patterns []string,
) (*linter.Context, []*goanalysis.Linter, error) {
	enabled, err := db.GetEnabledLintersMap()
	if err != nil {
		return nil, nil, err
	}
	var linters []*goanalysis.Linter
	for _, name := range slices.Sorted(maps.Keys(enabled)) {
		l, ok := enabled[name].Linter.(*goanalysis.Linter)
		if !ok {
			return nil, nil, fmt.Errorf("fastlint does not support the linter %s", name)
		}
		linters = append(linters, l)
	}
	// Without NeedExportFile, the go command does not compile anything.
	configs := []*linter.Config{{LoadMode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
		packages.NeedImports | packages.NeedDeps | packages.NeedModule | packages.NeedTypesSizes}}
	all, pkgs, err := lint.NewPackageLoader(logger, cfg, patterns, goenv, load.NewGuard()).Load(context.Background(), configs)
	if err != nil {
		return nil, nil, err
	}
	return &linter.Context{Packages: pkgs, OriginalPackages: all, Cfg: cfg, Log: logger}, linters, nil
}

func analyze(
	lintCtx *linter.Context, linters []*goanalysis.Linter, rules *ruleguardRules, cache diskCache, goenv *goutil.Env,
) (issues []*result.Issue, summary string, err error) {
	owner := map[*analysis.Analyzer]string{}
	var roots []*analysis.Analyzer
	fast := fastAnalyzers(lintCtx.Cfg, lintCtx.Log)
	for _, l := range linters {
		if a := fast[l.Name()]; a != nil {
			owner[a] = l.Name()
			roots = append(roots, a)
			continue
		}
		if err := linterPreRun(l, lintCtx); err != nil {
			return nil, "", fmt.Errorf("prepare %s: %w", l.Name(), err)
		}
		analyzers := linterAnalyzers(l)
		if l.Name() == "gocritic" && rules != nil {
			analyzers = append(slices.Clone(analyzers), rules.analyzer())
		}
		for _, a := range analyzers {
			owner[a] = l.Name()
		}
		roots = append(roots, analyzers...)
	}
	factSalt, lintSalt, err := cacheSalts(lintCtx.Cfg, goenv.Get("GOROOT"), owner, rules)
	if err != nil {
		return nil, "", err
	}
	eng, err := newEngine(lintCtx.Packages, roots, cache, lintCtx.Cfg.GetBasePath(), factSalt, lintSalt)
	if err != nil {
		return nil, "", err
	}
	eng.owner = owner
	eng.run()

	for _, l := range linters {
		if fast[l.Name()] != nil {
			continue
		}
		for _, is := range linterReportIssues(l, lintCtx) {
			n := eng.passNode[is.Pass]
			if n == nil {
				return nil, "", fmt.Errorf("%s reported an issue for an unknown package", l.Name())
			}
			if is.FromLinter == "" {
				is.FromLinter = l.Name()
			}
			n.issues = append(n.issues, is.Issue)
		}
	}
	issues, err = eng.finish()
	if _, ok := errors.AsType[compileError](err); ok {
		err = fmt.Errorf("%w\nIf generated code is missing, generate it first", err)
	}
	return issues, fmt.Sprintf("%d of %d packages linted, %d dependencies scanned for facts",
		eng.lintedCount.Load(), len(lintCtx.Packages), eng.factsCount.Load()), err
}

// cacheSalts cover everything outside the source code that can change a result. factSalt has this
// binary, the Go version, the build settings, the enabled analyzers and their settings. lintSalt adds
// the ruleguard rules and the working directory, which dupl puts in its messages.
func cacheSalts(
	cfg *config.Config, goroot string, owner map[*analysis.Analyzer]string, rules *ruleguardRules,
) (factSalt, lintSalt string, err error) {
	h := sha256.New()
	exe, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	f, err := os.Open(exe)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	if _, err := io.Copy(h, f); err != nil {
		return "", "", err
	}
	goVersion, err := os.ReadFile(filepath.Join(goroot, "VERSION"))
	if err != nil {
		return "", "", err
	}
	h.Write(goVersion)
	fmt.Fprintln(h, cfg.Run.Go, os.Getenv("GOOS"), os.Getenv("GOARCH"))
	settings, err := json.Marshal(cfg.Linters.Settings)
	if err != nil {
		return "", "", err
	}
	h.Write(settings)
	names := make([]string, 0, len(owner))
	for a, l := range owner {
		names = append(names, l+"/"+a.Name)
	}
	slices.Sort(names)
	fmt.Fprintln(h, names)
	factSalt = hex.EncodeToString(h.Sum(nil))

	wd, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	rel, err := filepath.Rel(cfg.GetBasePath(), wd)
	if err != nil {
		return "", "", err
	}
	parts := []string{rel}
	if rules != nil {
		for i, name := range rules.names {
			parts = append(parts, filepath.Base(name), string(rules.contents[i]))
		}
	}
	return factSalt, sum(parts...), nil
}
