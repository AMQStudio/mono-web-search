# Mono-WebSearch

Web-search Waist-2 (`monoharness.body.v1`) capability plugin binary `plugin-web-search` (SearXNG/Tavily/Brave/DuckDuckGo providers, SSRF-guarded fetch). SearXNG runs by itself when Podman or Docker is there: its image (about 300 MB) is downloaded once, the container starts with the first search on a free port and stops with the plugin. Set `searxng.url` or `SEARXNG_URL` to use one elsewhere. The plugin is — extracted from MonoHarness `plugins/web-search`. Gateway plugin id remains `web-search`; binary name, config (`plugins/web-search.toml` via `MONOHARNESS_PLUGIN_CONFIG`), state dir (`MONOHARNESS_PLUGIN_STATE_DIR`/`MONOHARNESS_BODY_STATE_DIR`), and wire format are unchanged.

## Build / test

Requires sibling `Mono-SDK` (unpublished gate, see `EXTRACTION.md`):

```sh
cargo test
cargo build --release   # produces plugin-web-search
```

Offline smoke: feed a `body/discover` JSON-RPC line on stdin (no provider calls). Provider keys via env hints `TAVILY_API_KEY`, `BRAVE_API_KEY` (Gateway `secret_hints`). Capability metadata (`kind`, `spill`, `label`) is declared in `mono.plugin.toml`. License: Apache-2.0.
