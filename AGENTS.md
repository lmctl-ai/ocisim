# AGENTS.md

ocisim is a local OCI (Oracle Cloud Infrastructure) emulator on 127.0.0.1:4599, shipped as one native executable. It overlays ocisim sources on a pinned floci-oci upstream (`upstream.lock.json`, license in `FLOCI-LICENSE`).

## Relationships

```repo-map
repo: lmctl-ai/ocisim
tests: lmctl-ai/lmoci   # CI lmoci integration
```

## Start here

Read `durable-memory/index.md` first, then the chapter for your task. Read `README.md` for usage and the auth modes.

## Layout

- `src/` ocisim Java overlay sources.
- `scripts/` build, release and test scripts.
- `examples/` usage samples.
- `upstream.lock.json`, `VERSION` pins and version.

## Build and test

- `python3 scripts/build.py` (needs Python 3.12+, Maven 3.9+, GraalVM JDK 25 native-image).
- `python3 scripts/test-cli.py dist/ocisim` and `python3 scripts/test-integration.py dist/ocisim`.

## Rules

- Do not edit pinned upstream content; change the overlay and update `upstream.lock.json` deliberately.
- No secrets or real OCI credentials in the repo.
- Docs: Markdown only, no emoji, no transcripts.
- Do not change CI or release scripts without being asked.
