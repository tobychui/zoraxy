# Contributing to Zoraxy

The main Go module lives in `src/`. Example plugins in `example/plugins/` are
separate Go modules. Documentation lives in `docs/`.

## Requirements

- Go (stable; see `src/go.mod` for the minimum version)
- [golangci-lint](https://golangci-lint.run/usage/install/) v2
- Node.js with `npx` (only if you touch HTML/CSS/JS under `src/`)

## What CI checks

Workflow: `.github/workflows/ci.yaml`. It runs on every pull request, on pushes
to `main`, and manually via `workflow_dispatch`. All `run` steps default to the
`src/` working directory.

| Job | Check |
| --- | --- |
| `build-lint-format-and-test` | `go mod verify` |
| | `go mod tidy` |
| | `go build ./...` |
| | `golangci-lint` via `golangci-lint-action@v9` (config: `src/.golangci.yml`) |
| | `golangci-lint fmt --diff` (format check for go code) |
| | `npx prettier --check "**/*.{html,js,css}"` (Node.js) |
| | `go test ./...` |
| `security` | `govulncheck ./...` in `src/` |
| `check-example-plugins` | `go mod verify` + `go mod tidy` in `src/` |
| | `bash build_all.sh && git diff --exit-code -- .` in `example/plugins/` |

Notes:

- `golangci-lint` replaced the separate `go vet` and `staticcheck` steps, so
  those are covered by the lint job. The race detector (`go test -race`) is
  currently disabled in CI.
- The `check-example-plugins` drift check fails if building the plugins
  modifies any file under `example/plugins/` (see
  [Example plugins](#example-plugins)).
- `go mod tidy` in CI does not check for a diff, so run it locally before
  pushing.
- `.github/workflows/docker.yml` only runs on releases and is not a PR gate.

## Run the checks locally

From `src/`:

```sh
go mod verify
go mod tidy
go build ./...
golangci-lint run
golangci-lint fmt --diff
go test ./...
govulncheck ./...     # go install golang.org/x/vuln/cmd/govulncheck@latest
```

When you change HTML/CSS/JS files under `src/`, run the same prettier check CI
runs:

```sh
cd src
npx prettier --check "**/*.{html,js,css}"
```

Use `npx prettier --write "**/*.{html,js,css}"` to fix reported files.

## Example plugins

`example/plugins/<plugin>/mod/zoraxy_plugin` are vendored copies of
`src/mod/plugins/zoraxy_plugin`. `example/plugins/build_all.sh` deletes those
copies, re-copies the current SDK into every plugin, then runs `go mod tidy`
and `go build` in each plugin directory.

Run the example plugin check when touching plugin APIs or `example/plugins/`:

```sh
cd example/plugins
bash build_all.sh && git diff --exit-code -- .
```

If you changed `src/mod/plugins/zoraxy_plugin`, the copy step will make the
`example/plugins/**/mod/zoraxy_plugin` files show up as modified. That is the
expected sync result: commit those changes (for example
`example/plugins: sync zoraxy_plugin SDK copy`) together with the SDK change.
Do not run `git checkout -- example/plugins` to discard them, otherwise the
copies become stale again and CI's `check-example-plugins` job will fail. The
built plugin binaries are ignored by `example/plugins/.gitignore` and do not
show up in `git status`.

## golangci-lint

The config is `src/.golangci.yml`, so run the linter from `src/`:

```sh
cd src
golangci-lint run
```

It uses the standard linter set (`errcheck`, `govet`, `ineffassign`,
`staticcheck`, `unused`) and configures `gofmt`, `gofumpt` and `goimports` as
formatters. `golangci-lint run` only runs linters; formatting is checked in CI
with `golangci-lint fmt --diff`. Use `golangci-lint fmt` to fix formatting.

The whole module is currently lint-clean and format-clean, so any new issue
fails CI.

### Autofix and suppressing lint

Linters (and formatters) that support autofix can be applied from `src/`:

```sh
golangci-lint run --fix
```

`golangci-lint fmt` remains the dedicated formatter command.

If a finding is a deliberate false positive, suppress it with a scoped
`//nolint` directive and state the reason:

```go
//nolint:errcheck // best-effort close; the error is not actionable here
_ = f.Close()
```

Prefer `//nolint:<linter>` over a bare `//nolint`, and avoid suppressing new
issues just to pass CI; fix them or explain the justification in the PR.

References:

- [Configuration file](https://golangci-lint.run/docs/configuration/file/)
- [Linter settings](https://golangci-lint.run/docs/linters/configuration/)
- [Formatter settings](https://golangci-lint.run/docs/formatters/configuration/)
- [False positives and nolint](https://golangci-lint.run/docs/linters/false-positives/)

## Reference pre-commit hook

The repository does not install a hook automatically. A reference hook you can
copy to `.git/hooks/pre-commit` (and `chmod +x`) is:

```sh
#!/bin/sh
# Reference pre-commit hook for Zoraxy: format check + lint.
set -eu

cd "$(git rev-parse --show-toplevel)"

staged_go=$(git diff --cached --name-only --diff-filter=ACM -- '*.go')
staged_web=$(git diff --cached --name-only --diff-filter=ACM -- 'src/*.html' 'src/*.js' 'src/*.css')

[ -z "${staged_go}${staged_web}" ] && exit 0

if [ -n "$staged_go" ]; then
	# Go source paths never contain spaces, so plain word splitting is fine here.
	# shellcheck disable=SC2086
	unformatted=$(gofmt -l $staged_go)
	if [ -n "$unformatted" ]; then
		echo "Not gofmt'ed:" >&2
		printf '%s\n' "$unformatted" >&2
		echo "Fix with: gofmt -w <file>" >&2
		exit 1
	fi
fi

if [ -n "$staged_web" ]; then
	if command -v npx >/dev/null 2>&1; then
		# shellcheck disable=SC2086
		npx prettier --check $staged_web
	else
		echo "npx not found, skipping prettier check (see CONTRIBUTING.md)" >&2
	fi
fi

if [ -n "$staged_go" ] && printf '%s\n' "$staged_go" | grep -q '^src/'; then
	if ! command -v golangci-lint >/dev/null 2>&1; then
		echo "golangci-lint not found, skipping lint (see CONTRIBUTING.md)" >&2
		exit 0
	fi
	cd src
	golangci-lint fmt --diff
	golangci-lint run --timeout=5m
fi
```

The hook does not run tests, `govulncheck` or the example plugin build because
they are too slow for every commit; CI runs them. Skip it temporarily with
`git commit --no-verify`.

## Push and pull request rules

- Open pull requests against the active `vX.X.X` development branch (for
  example `v3.3.6`), **not** `main`. `main` only receives merges from a
  development/release branch.
- Keep each PR focused on one change.
- Every PR must pass all CI jobs above. New code must be formatted, pass
  `golangci-lint`, `go test ./...`, and keep `govulncheck` clean.
- Run `go mod tidy` after changing dependencies and commit `src/go.sum` when
  needed.
- If you change plugin APIs, rebuild the example plugins with
  `example/plugins/build_all.sh` and commit the resulting updates so the drift
  check stays green.
- Do not commit local state or build artifacts (for example `src/sys.db`,
  `src/sys.uuid`, `src/zoraxy`, `src/dist/`, `src/log/`); they are listed in
  `.gitignore`.
- Describe what changed, why, and how you tested it in the PR description.
