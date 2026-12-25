//! Managed SearXNG sidecar controller (`podman` / `docker`) for `plugin-web-search`.
//!
//! With `[searxng].mode = "sidecar"` (the default) in `web-search.toml`, [`ContainerSidecarManager`]
//! provisions a localhost-only `settings.yml` (enabling `format=json` and disabling loopback
//! rate-limiting) under `MONOHARNESS_PLUGIN_STATE_DIR/searxng/`, lazily launches the SearXNG
//! container on `127.0.0.1:<port>` on the first `web.search` call, polls until HTTP-ready, and
//! stops/removes the container on `body/shutdown` or process drop.

use std::fmt;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::{ContainerRuntime, SearxngExtensionConfig};
use crate::transport::{HttpRequest, WebTransport};

/// Structured error returned when starting or provisioning the managed SearXNG sidecar fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarError {
    RuntimeUnavailable(String),
    /// The image is still being downloaded.
    Preparing(String),
    ProvisionFailed(String),
    StartFailed(String),
    Timeout(String),
}

impl SidecarError {
    /// Stable diagnostic code surfaced in [`crate::providers::ProviderAttempt::reason`].
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::RuntimeUnavailable(_) => "sidecar_runtime_unavailable",
            Self::Preparing(_) => "sidecar_preparing",
            Self::ProvisionFailed(_) => "sidecar_provision_failed",
            Self::StartFailed(_) => "sidecar_start_failed",
            Self::Timeout(_) => "sidecar_timeout",
        }
    }
}

impl fmt::Display for SidecarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RuntimeUnavailable(m)
            | Self::Preparing(m)
            | Self::ProvisionFailed(m)
            | Self::StartFailed(m)
            | Self::Timeout(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SidecarError {}

/// Lifecycle abstraction for the optional local SearXNG sidecar so tests stay 100% offline.
pub trait SearxngSidecarManager: Send + Sync {
    /// Ensures the managed SearXNG sidecar is running and returns its loopback base URL.
    fn ensure_started(
        &self,
        cfg: &SearxngExtensionConfig,
        transport: &dyn WebTransport,
    ) -> Result<String, SidecarError>;

    /// Downloads what the first search needs, in the background.
    fn prepare(&self, _cfg: &SearxngExtensionConfig) {}

    /// Stops and removes any managed sidecar container. Must be idempotent.
    fn stop(&self);
}

/// Default offline/disabled sidecar manager used by unit tests and non-sidecar setups.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSidecarManager;

impl SearxngSidecarManager for NoopSidecarManager {
    fn ensure_started(
        &self,
        _cfg: &SearxngExtensionConfig,
        _transport: &dyn WebTransport,
    ) -> Result<String, SidecarError> {
        Err(SidecarError::RuntimeUnavailable(
            "managed SearXNG sidecar controller is not attached".to_owned(),
        ))
    }

    fn stop(&self) {}
}

#[derive(Debug)]
struct ManagedContainer {
    runtime: &'static str,
    container_name: String,
    base_url: String,
    temp_dir: Option<PathBuf>,
}

/// Live Podman/Docker sidecar manager for `plugin-web-search`.
pub struct ContainerSidecarManager {
    state_dir: Option<PathBuf>,
    running: Mutex<Option<ManagedContainer>>,
    download: Mutex<Option<thread::JoinHandle<()>>>,
}

impl ContainerSidecarManager {
    /// Constructs a [`ContainerSidecarManager`] storing provisioned config under `state_dir`.
    #[must_use]
    pub fn new(state_dir: Option<PathBuf>) -> Self {
        Self {
            state_dir,
            running: Mutex::new(None),
            download: Mutex::new(None),
        }
    }

    /// Whether the image is here. When it is not, a download runs afterwards.
    fn has_image(&self, runtime: &'static str, image: &str) -> bool {
        let mut download = self
            .download
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if download.as_ref().is_some_and(|d| !d.is_finished()) {
            return false;
        }
        if quietly(runtime, &["image", "inspect", image]) {
            return true;
        }
        let image = image.to_owned();
        *download = Some(thread::spawn(move || {
            quietly(runtime, &["pull", &image]);
        }));
        false
    }
}

/// Runs a command of the container program without output; `true` when it worked.
fn quietly(runtime: &str, args: &[&str]) -> bool {
    Command::new(runtime)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl SearxngSidecarManager for ContainerSidecarManager {
    fn prepare(&self, cfg: &SearxngExtensionConfig) {
        if let Ok(runtime) = detect_container_runtime(cfg.runtime) {
            if let Some(state) = &self.state_dir {
                remove_left_over(runtime, &state.join("searxng"));
            }
            self.has_image(runtime, cfg.image.trim());
        }
    }

    fn ensure_started(
        &self,
        cfg: &SearxngExtensionConfig,
        transport: &dyn WebTransport,
    ) -> Result<String, SidecarError> {
        let mut guard = self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(ref existing) = *guard
            && is_container_running(existing.runtime, &existing.container_name)
        {
            return Ok(existing.base_url.clone());
        }
        if let Some(old) = guard.take() {
            stop_managed_container(&old);
        }

        let runtime = detect_container_runtime(cfg.runtime)?;
        if !self.has_image(runtime, cfg.image.trim()) {
            return Err(SidecarError::Preparing(format!(
                "'{}' is being downloaded",
                cfg.image.trim()
            )));
        }
        let port = match cfg.port {
            0 => free_port()?,
            port => port,
        };
        let expected_url = format!("http://127.0.0.1:{port}");
        let (work_dir, owned_temp) = match &self.state_dir {
            Some(base) => (base.join("searxng"), None),
            None => {
                let dir = std::env::temp_dir().join(format!(
                    "monoharness-searxng-{}-{}",
                    std::process::id(),
                    port
                ));
                (dir.clone(), Some(dir))
            }
        };

        let provisioned = provision_searxng_dir(&work_dir, cfg)?;
        let container_name = format!("monoharness-searxng-{port}");

        remove_left_over(runtime, &work_dir);
        let _ = fs::write(work_dir.join(NAME_FILE), &container_name);

        let mut cmd = Command::new(runtime);
        cmd.args([
            "run",
            "-d",
            "--rm",
            "--name",
            &container_name,
            "-p",
            &format!("127.0.0.1:{port}:8080"),
            "-v",
            &format!(
                "{}:/etc/searxng/settings.yml:ro",
                provisioned.settings_path.display()
            ),
            "-e",
            &format!("SEARXNG_BASE_URL={expected_url}/"),
            "-e",
            "SEARXNG_BIND_ADDRESS=0.0.0.0",
            "-e",
            "SEARXNG_PORT=8080",
        ]);
        if let Some(ref py_dir) = provisioned.py_dir {
            cmd.args([
                "-v",
                &format!("{}:/etc/searxng/py:ro", py_dir.display()),
                "-e",
                "PYTHONPATH=/etc/searxng/py",
                "-e",
                &format!(
                    "MONOHARNESS_SEARXNG_IMPERSONATE={}",
                    cfg.tls_impersonate.trim()
                ),
            ]);
        }
        cmd.arg(cfg.image.trim());
        cmd.stdin(Stdio::null());

        let output = cmd.output().map_err(|e| {
            SidecarError::StartFailed(format!("failed spawning '{runtime} run': {e}"))
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let snippet = stderr.trim().chars().take(240).collect::<String>();
            return Err(SidecarError::StartFailed(format!(
                "'{runtime} run' exited with {}: {snippet}",
                output.status
            )));
        }

        let managed = ManagedContainer {
            runtime,
            container_name,
            base_url: expected_url.clone(),
            temp_dir: owned_temp,
        };

        if let Err(err) = wait_until_ready(
            &managed,
            Duration::from_secs(cfg.startup_timeout_secs.max(1)),
            transport,
        ) {
            stop_managed_container(&managed);
            return Err(err);
        }

        *guard = Some(managed);
        Ok(expected_url)
    }

    fn stop(&self) {
        let mut guard = self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(managed) = guard.take() {
            stop_managed_container(&managed);
        }
    }
}

impl Drop for ContainerSidecarManager {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Holds the name of the container that this installation started last.
const NAME_FILE: &str = "container";

/// Removes the container of this installation that a power cut left running.
fn remove_left_over(runtime: &str, work_dir: &Path) {
    if let Ok(old) = fs::read_to_string(work_dir.join(NAME_FILE)) {
        quietly(runtime, &["rm", "-f", old.trim()]);
        let _ = fs::remove_file(work_dir.join(NAME_FILE));
    }
}

fn free_port() -> Result<u16, SidecarError> {
    TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .map_err(|e| SidecarError::StartFailed(format!("no free port: {e}")))
}

struct ProvisionedPaths {
    settings_path: PathBuf,
    py_dir: Option<PathBuf>,
}

/// Renders the managed SearXNG `settings.yml`: JSON output, and engines that answer the question.
/// Bing is off: for questions that are not English it returned pages about something else.
#[must_use]
pub fn render_searxng_settings_yaml(secret_key: &str) -> String {
    format!(
        "# Auto-generated by MonoHarness plugin-web-search (managed SearXNG sidecar)\n\
         use_default_settings: true\n\
         general:\n\
         \x20\x20contact_url: \"mailto:monoharness@localhost\"\n\
         server:\n\
         \x20\x20secret_key: \"{secret_key}\"\n\
         \x20\x20limiter: false\n\
         \x20\x20image_proxy: false\n\
         search:\n\
         \x20\x20formats:\n\
         \x20\x20\x20\x20- html\n\
         \x20\x20\x20\x20- json\n\
         outgoing:\n\
         \x20\x20request_timeout: 5.0\n\
         \x20\x20max_request_timeout: 8.0\n\
         engines:\n\
         \x20\x20- name: brave\n\
         \x20\x20\x20\x20disabled: false\n\
         \x20\x20- name: bing\n\
         \x20\x20\x20\x20disabled: true\n\
         \x20\x20- name: google cse\n\
         \x20\x20\x20\x20disabled: false\n\
         \x20\x20\x20\x20weight: 2\n\
         \x20\x20- name: wikipedia\n\
         \x20\x20\x20\x20disabled: false\n\
         \x20\x20- name: bing news\n\
         \x20\x20\x20\x20disabled: false\n\
         \x20\x20- name: google news\n\
         \x20\x20\x20\x20disabled: false\n"
    )
}

const SITECUSTOMIZE_PY: &str = r#"import os
_imp = os.environ.get("MONOHARNESS_SEARXNG_IMPERSONATE", "").strip()
if _imp:
    try:
        import curl_cffi.requests.session as _s
        _orig = _s.BaseSession.__init__
        def _patched(self, *args, **kwargs):
            if kwargs.get("impersonate") == "chrome":
                kwargs["impersonate"] = _imp
            return _orig(self, *args, **kwargs)
        _s.BaseSession.__init__ = _patched
    except Exception:
        pass
"#;

fn provision_searxng_dir(
    dir: &Path,
    cfg: &SearxngExtensionConfig,
) -> Result<ProvisionedPaths, SidecarError> {
    fs::create_dir_all(dir).map_err(|e| {
        SidecarError::ProvisionFailed(format!(
            "failed creating searxng sidecar dir '{}': {e}",
            dir.display()
        ))
    })?;
    set_dir_world_readable(dir);

    let secret_key = load_or_create_secret_key(&dir.join(".secret_key"))?;
    let settings_path = dir.join("settings.yml");
    let yaml = render_searxng_settings_yaml(&secret_key);
    fs::write(&settings_path, yaml).map_err(|e| {
        SidecarError::ProvisionFailed(format!("failed writing '{}': {e}", settings_path.display()))
    })?;
    set_file_world_readable(&settings_path);

    let py_dir = if cfg.tls_impersonate.trim().is_empty() {
        None
    } else {
        let p = dir.join("py");
        fs::create_dir_all(&p).map_err(|e| {
            SidecarError::ProvisionFailed(format!("failed creating '{}': {e}", p.display()))
        })?;
        set_dir_world_readable(&p);
        let sitecustomize = p.join("sitecustomize.py");
        fs::write(&sitecustomize, SITECUSTOMIZE_PY).map_err(|e| {
            SidecarError::ProvisionFailed(format!(
                "failed writing '{}': {e}",
                sitecustomize.display()
            ))
        })?;
        set_file_world_readable(&sitecustomize);
        Some(p)
    };

    Ok(ProvisionedPaths {
        settings_path,
        py_dir,
    })
}

fn load_or_create_secret_key(path: &Path) -> Result<String, SidecarError> {
    if let Ok(existing) = fs::read_to_string(path) {
        let trimmed = existing.trim();
        if trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(trimmed.to_owned());
        }
    }

    let key = generate_hex_secret_32();
    fs::write(path, format!("{key}\n")).map_err(|e| {
        SidecarError::ProvisionFailed(format!("failed writing '{}': {e}", path.display()))
    })?;
    set_file_owner_only(path);
    Ok(key)
}

fn generate_hex_secret_32() -> String {
    let mut bytes = [0u8; 32];
    #[cfg(unix)]
    let filled = {
        use std::io::Read;
        fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .is_ok()
    };
    #[cfg(not(unix))]
    let filled = false;

    if !filled {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        let pid = u64::from(std::process::id());
        let mut state =
            (nanos as u64) ^ ((nanos >> 64) as u64) ^ pid.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15;
        for chunk in bytes.as_chunks_mut::<8>().0 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
    }

    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn detect_container_runtime(preferred: ContainerRuntime) -> Result<&'static str, SidecarError> {
    let candidates: &[&'static str] = match preferred {
        ContainerRuntime::Auto => &["podman", "docker"],
        ContainerRuntime::Podman => &["podman"],
        ContainerRuntime::Docker => &["docker"],
    };
    for &bin in candidates {
        if quietly(bin, &["--version"]) {
            return Ok(bin);
        }
    }
    Err(SidecarError::RuntimeUnavailable(format!(
        "no container runtime available for searxng sidecar (tried: {})",
        candidates.join(", ")
    )))
}

fn is_container_running(runtime: &str, name: &str) -> bool {
    Command::new(runtime)
        .args(["inspect", "-f", "{{.State.Running}}", name])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|out| {
            out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true"
        })
}

fn wait_until_ready(
    managed: &ManagedContainer,
    timeout: Duration,
    transport: &dyn WebTransport,
) -> Result<(), SidecarError> {
    let deadline = Instant::now() + timeout;
    let probe_url = format!("{}/", managed.base_url);
    let mut polls = 0u32;

    while Instant::now() < deadline {
        if let Ok(resp) = transport.send_request(HttpRequest::get(&probe_url))
            && resp.status > 0
            && resp.status < 500
        {
            return Ok(());
        }
        polls += 1;
        if polls.is_multiple_of(4)
            && !is_container_running(managed.runtime, &managed.container_name)
        {
            return Err(SidecarError::StartFailed(format!(
                "searxng sidecar container '{}' exited before becoming ready",
                managed.container_name
            )));
        }
        thread::sleep(Duration::from_millis(250));
    }

    Err(SidecarError::Timeout(format!(
        "searxng sidecar '{}' did not become ready within {}s",
        managed.container_name,
        timeout.as_secs()
    )))
}

fn stop_managed_container(managed: &ManagedContainer) {
    quietly(
        managed.runtime,
        &["stop", "-t", "2", &managed.container_name],
    );
    quietly(managed.runtime, &["rm", "-f", &managed.container_name]);
    if let Some(ref tmp) = managed.temp_dir {
        let _ = fs::remove_dir_all(tmp);
    }
}

#[cfg(unix)]
fn set_dir_world_readable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
}

#[cfg(not(unix))]
fn set_dir_world_readable(_path: &Path) {}

#[cfg(unix)]
fn set_file_world_readable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
}

#[cfg(not(unix))]
fn set_file_world_readable(_path: &Path) {}

#[cfg(unix)]
fn set_file_owner_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_file_owner_only(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn provision_searxng_dir_writes_json_enabled_settings_and_persists_secret_key() {
        let tmp = TempDir::new().unwrap();
        let cfg = SearxngExtensionConfig::default();

        let paths = provision_searxng_dir(tmp.path(), &cfg).unwrap();
        assert!(paths.settings_path.exists());
        let py_dir = paths.py_dir.expect("default tls_impersonate writes py_dir");
        assert!(py_dir.join("sitecustomize.py").exists());

        let yaml1 = fs::read_to_string(&paths.settings_path).unwrap();
        assert!(yaml1.contains("use_default_settings: true"));
        assert!(yaml1.contains("- json"));
        assert!(yaml1.contains("limiter: false"));
        assert!(yaml1.contains("contact_url: \"mailto:monoharness@localhost\""));

        let key1 = fs::read_to_string(tmp.path().join(".secret_key")).unwrap();
        assert_eq!(key1.trim().len(), 64);

        // Second provision reuses the same secret key.
        let _ = provision_searxng_dir(tmp.path(), &cfg).unwrap();
        let key2 = fs::read_to_string(tmp.path().join(".secret_key")).unwrap();
        assert_eq!(key1, key2);

        // Empty tls_impersonate skips sitecustomize.py mount.
        let mut no_imp = cfg;
        no_imp.tls_impersonate.clear();
        let paths2 = provision_searxng_dir(tmp.path(), &no_imp).unwrap();
        assert!(paths2.py_dir.is_none());
    }
}
