//! Lightweight contract validation for `plugin-metadata.json`.
//! Deterministic fallback: requested locale -> `en` -> `canonical_name`.

#![forbid(unsafe_code)]

use serde_json::Value;
use std::path::PathBuf;

fn metadata() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugin-metadata.json");
    let text = std::fs::read_to_string(&path).expect("plugin-metadata.json present");
    serde_json::from_str(&text).expect("plugin-metadata.json parses")
}

#[test]
fn metadata_contract_en_and_id_present() {
    let m = metadata();
    assert_eq!(m["schema"], 2);
    assert_eq!(m["id"], "web-search");
    assert_eq!(m["assistant_scope"], "all_assistants");
    let svg = m["icon_svg"].as_str().expect("icon_svg string");
    monoharness_body_kit::validate_icon_svg(svg).expect("valid icon_svg");
    let visual: monoharness_body_kit::PluginVisualMetadata =
        serde_json::from_value(m.clone()).expect("PluginVisualMetadata parses");
    assert!(!visual.config_schema.is_empty(), "config_schema non-empty");
    assert_eq!(
        m["fallback"],
        serde_json::json!(["requested", "en", "canonical_name"])
    );
    for locale in ["en", "id"] {
        let loc = &m["locales"][locale];
        for field in [
            "display_name",
            "summary",
            "description",
            "setup_guidance",
            "permissions",
        ] {
            let v = loc[field].as_str().unwrap_or_default();
            assert!(!v.trim().is_empty(), "{locale}.{field} must be non-empty");
        }
        assert!(
            !loc["display_name"].as_str().unwrap().starts_with("Mono"),
            "{locale}.display_name must not carry the repo Mono prefix"
        );
    }
}

#[test]
fn mono_plugin_manifest_matches_advertised_capabilities() {
    use monoharness_body_sdk::{BodyDiscoverParams, BodyHandler, BodyId, PlaceId, Waist2Headers};
    use std::collections::BTreeSet;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest_text =
        std::fs::read_to_string(root.join("mono.plugin.toml")).expect("mono.plugin.toml present");
    let doc: toml::Value = toml::from_str(&manifest_text).expect("mono.plugin.toml parses");

    let manifest_caps = doc["contributes"]["capabilities"]
        .as_table()
        .expect("contributes.capabilities table");

    let mut body = plugin_web_search::WebSearchBody::new(
        BodyId::new(plugin_web_search::DEFAULT_BODY_ID),
        PlaceId::new(plugin_web_search::DEFAULT_PLACE),
        plugin_web_search::WebSearchConfig::default(),
        plugin_web_search::MockWebTransport::new(),
        plugin_web_search::MockDnsResolver::new(),
        plugin_web_search::MemoryEnv::new(),
    );
    let discovered = body
        .discover(BodyDiscoverParams {
            headers: Waist2Headers::new("manifest-check"),
            body_id: None,
        })
        .expect("discover succeeds");

    let advertised_ids: BTreeSet<String> = discovered
        .capabilities
        .into_iter()
        .map(|c| c.id.as_str().to_owned())
        .collect();
    let manifest_ids: BTreeSet<String> = manifest_caps.keys().cloned().collect();
    assert_eq!(
        manifest_ids, advertised_ids,
        "mono.plugin.toml capability ids must match advertised descriptors"
    );

    for (cap_id, value) in manifest_caps {
        let entry = value
            .as_table()
            .unwrap_or_else(|| panic!("{cap_id} entry must be a table"));
        for key in entry.keys() {
            assert!(
                matches!(
                    key.as_str(),
                    "kind" | "spill" | "label" | "subject" | "activity"
                ),
                "unknown key '{key}' in capability metadata for {cap_id}"
            );
        }
        let kind = entry
            .get("kind")
            .and_then(toml::Value::as_str)
            .unwrap_or_else(|| panic!("missing string kind for {cap_id}"));
        assert!(
            matches!(kind, "read" | "write" | "exec" | "network"),
            "invalid kind '{kind}' for {cap_id}"
        );
        assert!(
            entry.get("spill").and_then(toml::Value::as_bool).is_some(),
            "missing boolean spill for {cap_id}"
        );
        let label = entry
            .get("label")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        assert!(!label.trim().is_empty(), "empty label for {cap_id}");
        // Texts of the step in English and Indonesian; what `{subject}` stands for is named beside them.
        for locale in ["en", "id"] {
            for state in ["running", "done"] {
                let text = entry
                    .get("activity")
                    .and_then(|a| a.get(locale))
                    .and_then(|a| a.get(state))
                    .and_then(toml::Value::as_str)
                    .unwrap_or("");
                assert!(
                    !text.trim().is_empty(),
                    "missing {locale} {state} text for {cap_id}"
                );
                assert!(
                    !text.contains("{subject}") || entry.get("subject").is_some(),
                    "{cap_id} uses {{subject}} without naming it"
                );
            }
        }
    }
}
