# Contributing to Wayline

Wayline is licensed AGPL-3.0-or-later. By contributing you agree your
contribution is released under that license.

Read [AGENTS.md](AGENTS.md) first for the product invariants (read-only,
no homelab hardcoding, edge scrubbing, no secret logging).

## How changes land

- **Trunk-based.** `main` is the only long-lived branch. Work on a short-lived
  branch off `main`, or land through the project's Graft line.
- **Small, scoped changes.** One area per PR or Graft land.
- **Required checks** are `go` and `web`. They run on both `pull_request` and
  `merge_group` and always report, so docs-only changes still get a result.
- **No version bumps** in feature PRs. Versions change in the release PR.
- Releases are `v*` tags on `main`.

## Before you push

```sh
make lint test
make web-test web-build
```
