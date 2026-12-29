// SPDX-FileCopyrightText: Copyright 2026 Dash0 Inc.
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"go/token"
	"go/types"
	_ "unsafe"

	"github.com/securego/gosec/v2"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/golangci/golangci-lint/v2/pkg/config"
	"github.com/golangci/golangci-lint/v2/pkg/goanalysis"
	"github.com/golangci/golangci-lint/v2/pkg/lint/linter"
)

// golangci-lint does not export these methods.

//go:linkname linterPreRun github.com/golangci/golangci-lint/v2/pkg/goanalysis.(*Linter).preRun
func linterPreRun(l *goanalysis.Linter, ctx *linter.Context) error

//go:linkname linterAnalyzers github.com/golangci/golangci-lint/v2/pkg/goanalysis.(*Linter).getAnalyzers
func linterAnalyzers(l *goanalysis.Linter) []*analysis.Analyzer

//go:linkname linterReportIssues github.com/golangci/golangci-lint/v2/pkg/goanalysis.(*Linter).reportIssues
func linterReportIssues(l *goanalysis.Linter, ctx *linter.Context) []*goanalysis.Issue

// x/tools keeps the export data format that describes a single package, the way it derives a package
// name from an import path, and the resolution of dynamic calls in internal packages.

type exportItem struct {
	Name, Path string
	Pkg        *types.Package
	_          uint64
	_          map[string]uint64
}

//go:linkname exportShallow golang.org/x/tools/internal/gcimporter.IExportShallow
func exportShallow(fset *token.FileSet, pkg *types.Package, reportf func(string, ...any)) ([]byte, error)

//go:linkname importShallow golang.org/x/tools/internal/gcimporter.IImportShallow
func importShallow(fset *token.FileSet, getPackages func([]exportItem) error, data []byte, path string, reportf func(string, ...any)) (*types.Package, error)

//go:linkname assumedPackageName golang.org/x/tools/internal/imports.ImportPathToAssumedName
func assumedPackageName(importPath string) string

//go:linkname calleesWithin golang.org/x/tools/go/callgraph/internal/chautil.LazyCallees
func calleesWithin(funcs map[*ssa.Function]bool) func(ssa.CallInstruction) []*ssa.Function

//go:linkname gosecConfig github.com/golangci/golangci-lint/v2/pkg/golinters/gosec.toGosecConfig
func gosecConfig(settings *config.GoSecSettings) gosec.Config
