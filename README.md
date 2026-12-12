# Mono-WebSearch

Web-search Waist-2 (`monoagens.body.v1`) capability plugin binary `plugin-web-search` (SearXNG/Tavily/Brave/DuckDuckGo providers, SSRF-guarded fetch) — extracted from MonoHarness `plugins/web-search`. Gateway plugin id remains `web-search`; binary name, config (`plugins/web-search.toml` via `MONOAGENS_PLUGIN_CONFIG`), state dir (`MONOAGENS_PLUGIN_STATE_DIR`/`MONOAGENS_BODY_STATE_DIR`), and wire format are unchanged.

## Build / test

Requires sibling `Mono-SDK` (unpublished gate, see `EXTRACTION.md`):

```sh
cargo test
cargo build --release   # produces plugin-web-search
```

Offline smoke: feed a `body/discover` JSON-RPC line on stdin (no provider calls). Provider keys via env hints `TAVILY_API_KEY`, `BRAVE_API_KEY` (Gateway `secret_hints`). License: Apache-2.0.
