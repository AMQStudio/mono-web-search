# Extraction

- Source: MonoHarness@`292c7435`, path `plugins/web-search/` → repository root.
- History attribution: `EXTRACTION-HISTORY.txt` (`git log --follow -- plugins/web-search`; `git-filter-repo` unavailable, no history rewrite in source).
- Package/binary: `plugin-web-search` `0.1.0`, edition 2024, Apache-2.0. Gateway plugin id stays `web-search`.
- Manifest changes vs source (only): standalone `[workspace]` root + explicit versions, per-package lints matching MonoHarness, `monoharness-body-kit`/`monoharness-body-sdk` → `{ version = "0.1.0", path = "../Mono-SDK/..." }`, independent `Cargo.lock`. No `.rs` changes.

## Compatibility contract

- Waist-2 `monoharness.body.v1`, protocol `1.0`; compat `(M_msg == M_gw) && (m_msg <= m_gw)` (authority: MonoHarness `crates/protocol`).
- Binary `plugin-web-search`, config `web-search.toml` via `MONOHARNESS_PLUGIN_CONFIG`, state via `MONOHARNESS_PLUGIN_STATE_DIR`/`MONOHARNESS_BODY_STATE_DIR`; provider key env hints `TAVILY_API_KEY`/`BRAVE_API_KEY` unchanged. No migration. Live providers not exercised during extraction verification.

## Gates

1. **SDK publication:** `Mono-SDK` crates unpublished — needs `../Mono-SDK` sibling until crates.io publication.
2. **Conformance:** `monoharness-conformance body --level must` from MonoHarness (`scripts/conformance.sh`).
3. **Cutover:** MonoHarness `plugins/web-search` stays until owner-approved cutover verified. No remote/push/publication.
- OpenSpec: MonoHarness change `extract-remaining-first-party-plugins` (extends `extract-telegram-whatsapp-pilots`).
