//! Standalone `plugin-web-search` Waist-2 NDJSON `stdio` capability plugin binary.

#![forbid(unsafe_code)]

use std::io;
use std::path::Path;

use monoharness_body_kit::PersistentBodyRuntime;
use monoharness_body_sdk::{BodyId, PlaceId};
use plugin_web_search::{
    DEFAULT_BODY_ID, DEFAULT_PLACE, SearxngMode, WebSearchBody, WebSearchConfig,
    resolve_state_dir_from_env,
};

#[derive(Debug, Default, PartialEq, Eq)]
struct CliOptions {
    config_path: Option<String>,
    searxng_url: Option<String>,
    body_id: Option<String>,
    place: Option<String>,
}

fn parse_cli_args<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut opts = CliOptions::default();
    let mut it = args.into_iter().map(Into::into);
    while let Some(flag) = it.next() {
        let next_val = |flag_name: &str, iter: &mut dyn Iterator<Item = String>| {
            iter.next()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("missing non-empty value for {flag_name}"))
        };
        match flag.as_str() {
            "--config" => opts.config_path = Some(next_val("--config", &mut it)?),
            "--searxng-url" => opts.searxng_url = Some(next_val("--searxng-url", &mut it)?),
            "--body-id" => opts.body_id = Some(next_val("--body-id", &mut it)?),
            "--place" => opts.place = Some(next_val("--place", &mut it)?),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(opts)
}

fn main() {
    let opts = match parse_cli_args(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(err) => {
            eprintln!("plugin-web-search argument error: {err}");
            std::process::exit(2);
        }
    };

    let mut config = match opts.config_path.as_deref() {
        Some(path) => WebSearchConfig::load_or_init_from_path(Path::new(path)),
        None => WebSearchConfig::load_or_init_from_env(),
    }
    .unwrap_or_else(|err| {
        eprintln!("plugin-web-search config error: {err}");
        std::process::exit(1);
    });

    if let Some(url) = opts.searxng_url {
        config.searxng.mode = SearxngMode::External;
        config.searxng.url = url;
    }

    let state_dir = resolve_state_dir_from_env();
    let mut runtime = PersistentBodyRuntime::new(state_dir.clone());
    let body_id = BodyId::new(opts.body_id.as_deref().unwrap_or(DEFAULT_BODY_ID));
    let place = PlaceId::new(opts.place.as_deref().unwrap_or(DEFAULT_PLACE));
    let mut body = match WebSearchBody::with_live_in_state_dir(config, state_dir) {
        Ok(body) => body.with_identity(body_id, place),
        Err(err) => {
            eprintln!("plugin-web-search init error: {err}");
            std::process::exit(1);
        }
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(err) = runtime.run_stdio(stdin.lock(), stdout.lock(), &mut body) {
        eprintln!("plugin-web-search stdio error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_optional_cli_overrides() {
        let empty: [&str; 0] = [];
        assert_eq!(parse_cli_args(empty).unwrap(), CliOptions::default());

        let parsed = parse_cli_args([
            "--config",
            "/data/web-search.toml",
            "--searxng-url",
            "http://127.0.0.1:18890",
            "--body-id",
            "body-web-search",
            "--place",
            "saas:web-search",
        ])
        .unwrap();
        assert_eq!(
            parsed,
            CliOptions {
                config_path: Some("/data/web-search.toml".to_owned()),
                searxng_url: Some("http://127.0.0.1:18890".to_owned()),
                body_id: Some("body-web-search".to_owned()),
                place: Some("saas:web-search".to_owned()),
            }
        );
        assert!(parse_cli_args(["--unknown"]).is_err());
        assert!(parse_cli_args(["--searxng-url", "   "]).is_err());
    }
}
