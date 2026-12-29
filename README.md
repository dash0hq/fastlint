# fastlint

A faster way to run [golangci-lint](https://golangci-lint.run)'s linters while you edit. It reads your
`.golangci.yml`, runs the linters of the golangci-lint version it is built with, and aims to report
the same findings. Keep running golangci-lint in CI.

Times for a Go module with 422 packages, on 8 cores, one run each:

| Case | golangci-lint | fastlint |
|---|---|---|
| Empty cache | 216s | 58s |
| After editing a comment | 153s | 5.5s |
| After adding an exported function to a widely used package | 236s | 5.3s |

A run with an empty cache used 6.4 GB of memory on that module, and a run after an edit 1.2 GB.
Set `GOMEMLIMIT` to use less memory and more CPU.

## Use

```bash
fastlint                     # the module in the current directory
fastlint ./internal/...      # some packages
fastlint --fix               # apply suggested fixes, and format
fastlint --build-tags=foo
fastlint --version           # also prints the golangci-lint version
```

Build it with `go build .` in a checkout. The code you lint has to compile, so generate generated code
first.

It exits with 0 without findings, 1 with findings, and 3 when it cannot lint, for example because
the code does not compile.

Results are cached in the user cache directory, or in `$FASTLINT_CACHE`. Entries that no run read
for a week are deleted.

## Why it is faster

- **It re-lints a package only when an edit can change its findings.** For every package it records
  which declarations of other packages it uses. Adding an exported function re-lints one package,
  and changing a signature re-lints the packages that use it. golangci-lint re-lints every package
  that directly or indirectly imports an edited one.
- **It does not compile.** It type-checks the source and caches the declarations importers need.
  golangci-lint makes the go command compile every changed package and its importers first.
- **It skips work that does not change findings** in the slowest linters. `ruleguard.go` loads the
  rules once instead of for every package. `fast.go` replaces how gosec, goimports and wastedassign
  get to their findings.

## Maintaining it

- `linkname.go` reaches private functions of golangci-lint and x/tools. If an upgrade changes them,
  adapt it there.
- The tests edit a small module step by step and compare every result with golangci-lint's, using
  this repository's `.golangci.yml`. A linter that fastlint does not support fails there.
- Pushing a `v*` tag builds the binaries and publishes a release.

## License

[GPL-3.0](LICENSE), because it links golangci-lint.
