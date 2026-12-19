# traust-engine

The continuous-ops service for Traust, on traust-core: `traust_engine.ops` runs a
pack's assets through traust-core services. Finding identity, disposition,
persistence, tools and reporting belong to traust-core. Import as `traust_engine`.

## Architecture

| Module | Role |
|---|---|
| `traust_engine.ops` | Continuous ops: `Pack` (the pack's `assets.yaml`, checked against contracts `config/v1/pack`), the tick, admission and the reaper (`EngineLoop.run_once`), all through traust-core services |

This library ships **no configuration files and never loads config itself.**
The service entry point (`traust-engine run|shadow|record|diff|claim --core <core.yaml>
--pack <assets.yaml>`) builds traust-core's `Context` once from the files it is given and
passes core's services in; everything below it takes already-resolved arguments. `--core`
takes a separate core configuration file in `traust.yaml` format, not the `traust.yaml` in
an old configuration home. Set its `home:` to the deployment home (otherwise core defaults
to `~/.traust`); inline `locations:` are resolved relative to `core.yaml` by traust-core.
The engine imports only traust-core's public API: `traust_core.v1.context`, `models` and
`errors` (the consumer ratchet in CI holds it there).

Command templates can use `{run_id}`, `{lease_generation}`, `{worker}`, `{repo_url}`,
`{role}` and `{rule}`. Commands that record against an order take both its stable ID and
the generation returned by the original database claim. Core rejects writes, heartbeats,
and completions from an earlier generation, even if the same worker reclaimed the order.
Do not look up a new generation when submitting the result of old work.

`claim` leases only the assets the host can run. An asset whose `runner` labels carry
`llm` is a skill session — a runner pool's unit of work, whose image carries the agent
harness; the engine image has no agent CLI, so the claim leaves those orders queued for
their pool (the deployed claim workers' shape). A host that does carry the harness (the
local rig, an operator workstation with the agent CLI logged in) passes `--label llm` to
include them. Unlabeled assets stay claimable: the label vocabulary is a proposal, and a
pack yet to carry it names no executor the claim refuses to be.

`run` and `claim` take a repeatable `--asset NAME` to narrow an engine (or a claim worker)
to the named assets: the tick plans only those, admission leaves every other planned
order untouched for the engine that was given them, and the claim leases only their
orders — the shape of a deployment that splits its worker pools by asset, and of the
SDK's e2e, which runs the shipped pack for the few assets it needs. A name the pack
doesn't carry is a startup error naming it; the flag composes with `--label` (a named
`llm` asset still needs `--label llm` to be claimed). Quota buckets are per engine —
each keeps its own in-memory bucket for a shared key — so assets that share a quota
key belong in the same engine.

Typed adapter `scan()` results are scanner observations validated against
`adapter-result.schema.json`, not authored audit findings. Unreported CWEs,
description and remediation stay empty; adapters do not supply validity
verdicts. Scanner identity lives in `metadata.tool`; native fingerprints remain
in raw scanner candidates, not the domain finding fingerprint. Supplied
Finding metadata and declared workflow origins are preserved, and an explicit
unknown severity raises rather than becoming `low`.

## Install

Private Git (after tags are published):

```bash
uv add "traust-engine @ git+ssh://git@<your-forge>/<namespace>/traust-engine.git@v0.1.0"
```

Consumers pin library dependencies by commit, not release tag — a tag
needs a release cut first, a `rev` doesn't, which is what lets the
dependency chain (traust-core to engine) propagate
PR-to-PR instead of waiting on a tag at every hop:

```toml
[project]
dependencies = [
    "traust-engine",
]

[tool.uv.sources]
traust-engine = { git = "git@<your-forge>:<namespace>/traust-engine.git", rev = "<commit-sha>" }
```

Note `dependencies` carries bare names, no `>=` floor — the `rev` above is
the floor now, and a duplicated semver constraint is a second number that
can drift out of sync with it.

Local mono-checkout (sibling repos):

```bash
cd traust-engine && make setup && make test
```

`make setup` runs `uv sync` and enables `.githooks/`. Before opening an MR that
ships user-facing changes, run `make bump patch|minor|major`, add a
`## [X.Y.Z]` section to `CHANGELOG.md`, and `make check-release` (same gate as
CI `release:check-mr`). On merge to `main`, CI tags when `VERSION` is ahead of
the latest tag.

## Runtime configuration

Everything the service needs comes from its arguments: `--core` (a separate `core.yaml`
file in `traust.yaml` format, with `home:` set to the deployment home and inline
`locations:` resolved beside the file), `--pack` (the pack's `assets.yaml`), and
optionally `--pin`, `--feeds` and `--models`. Without an explicit `home:`, core defaults
to `~/.traust`. For feed-backed packs, pass the feeds registry path with `--feeds`;
the engine registers that registry with core and pins it into the run manifest. Without
`--feeds`, feed requirements are not registered, even though core ships a stock registry.
The harness documents deployment configuration; core owns and ships the stock tool pins,
safe-exec profiles and feeds registry, while runtime feed registration is explicit.

## Development

After clone:

```bash
make setup    # uv sync + enable .githooks
make lint
make test
```

Manual equivalents:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
uv build
```

Tests use minimal fixtures under `tests/fixtures/` (an estate-neutral config
home and a pack) — no sibling `traust` checkout required.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
