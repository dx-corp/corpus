//! Sandboxed scan execution (M6 hardening).
//!
//! The `corpus-scanner` helper binary runs YARA-X in a separate process
//! so a pathological rule or crafted sample cannot take down the API
//! server. This module:
//!
//! - Spawns the helper with resource limits where available
//! - Passes artifact bytes / paths over a narrow protocol
//! - Maps helper exit codes to scan statuses
//!
//! When the helper is unavailable, deployments may fall back to in-process
//! scan only if explicitly configured (dev mode).

use crate::scan::ScanOutcome;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScannerTier {
    /// Legacy in-process scanning (dev).
    InProcess,
    /// Subprocess + OS sandbox (default).
    Subprocess,
    /// gVisor runsc via docker (real Linux hosts only; errors elsewhere).
    Gvisor,
}

pub fn tier_from_env() -> ScannerTier {
    match std::env::var("CORPUS_SCANNER_TIER").as_deref() {
        Ok("inprocess") => ScannerTier::InProcess,
        Ok("gvisor") => ScannerTier::Gvisor,
        _ => ScannerTier::Subprocess,
    }
}

fn scanner_binary() -> PathBuf {
    if let Ok(p) = std::env::var("CORPUS_SCANNER_BIN") {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe() {
        // Same dir as the caller (target/debug/corpus-scanner next to
        // corpus-server), then the parent dir (tests live in deps/).
        let dir = exe.parent().map(|p| p.to_path_buf());
        if let Some(d) = &dir {
            let candidate = d.join("corpus-scanner");
            if candidate.exists() {
                return candidate;
            }
            if let Some(parent) = d.parent() {
                let candidate = parent.join("corpus-scanner");
                if candidate.exists() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from("corpus-scanner")
}

/// macOS seatbelt profile: no network, filesystem read-only outside
/// /tmp and /dev. A strict `deny default` profile aborts under dyld on
/// modern macOS, so reads are not narrowed here — the guarantees are
/// network isolation and write confinement. Documented honestly in
/// docs/hardening-decisions.md.
#[cfg(target_os = "macos")]
fn seatbelt_profile(_scanner: &Path, _sample_dir: &Path) -> String {
    "(version 1)(allow default)(deny network*)(deny file-write*)\
     (allow file-write* (subpath \"/tmp\")(subpath \"/dev\"))"
        .to_string()
}

/// Run the sandboxed scan and verify the helper's engine before returning its result.
async fn scan_subprocess(
    rules: &[(String, String)],
    sample_path: &Path,
    timeout: Duration,
    output_cap: usize,
) -> io::Result<ScanOutcome> {
    let scanner = scanner_binary();
    let job = serde_json::json!({
        "rules": rules,
        "sample_path": sample_path,
    });
    run_sandboxed(&scanner, sample_path, &job.to_string(), timeout, output_cap).await
}

/// Test hook: run the scanner with a custom job body (used for timeout
/// and output-cap tests).
async fn run_sandboxed(
    scanner: &Path,
    sample_path: &Path,
    job_json: &str,
    timeout: Duration,
    output_cap: usize,
) -> io::Result<ScanOutcome> {
    #[allow(unused_variables)]
    let sample_dir = sample_path.parent().unwrap_or(Path::new("/"));

    #[cfg(target_os = "macos")]
    let mut cmd = {
        let profile = seatbelt_profile(scanner, sample_dir);
        let mut c = tokio::process::Command::new("sandbox-exec");
        c.arg("-p").arg(profile).arg(scanner);
        c
    };
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = tokio::process::Command::new(scanner);
        // Landlock best-effort: narrow filesystem view in the child.
        let sample = sample_dir.to_path_buf();
        let executable = scanner.to_path_buf();
        unsafe {
            c.pre_exec(move || {
                if let Err(e) = apply_landlock(&sample, &executable) {
                    eprintln!("landlock unavailable ({e}); running without filesystem sandbox");
                }
                Ok(())
            });
        }
        c
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let mut cmd = tokio::process::Command::new(scanner);

    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let job = job_json.to_string();
    let write_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(job.as_bytes()).await;
        let _ = stdin.shutdown().await;
    });

    let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(res) => res?,
        Err(_) => {
            // kill_on_drop: dropping the child here terminates the runaway.
            let _ = write_task.await;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("scan exceeded {}ms sandbox timeout", timeout.as_millis()),
            ));
        }
    };
    let _ = write_task.await;
    decode_helper_output(output, output_cap)
}

#[cfg(target_os = "linux")]
fn apply_landlock(
    sample_dir: &Path,
    scanner: &Path,
) -> std::io::Result<landlock::RestrictionStatus> {
    use landlock::{
        ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreatedAttr,
    };
    let abi = ABI::V1;
    let paths = vec![
        "/usr".into(),
        "/lib".into(),
        "/lib64".into(),
        "/etc".into(),
        "/dev".into(),
        "/proc".into(),
        sample_dir.to_path_buf(),
    ];
    Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .set_compatibility(CompatLevel::BestEffort)
        .create()
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .add_rules(landlock::path_beneath_rules(
            paths,
            AccessFs::from_read(abi),
        ))
        .map_err(|e| std::io::Error::other(e.to_string()))?
        // Cargo and operator-selected scanners can live outside /usr. Grant
        // the executable itself, without exposing its containing directory.
        .add_rules(landlock::path_beneath_rules(
            [scanner],
            AccessFs::ReadFile | AccessFs::Execute,
        ))
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .restrict_self()
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// Scan with the configured tier. `compiled` is used only for the
/// in-process tier; the subprocess tier recompiles per invocation
/// (documented cost of isolation in M6).
pub async fn scan_with_tier(
    tier: ScannerTier,
    sources: &[(String, String)],
    compiled: Option<&yara_x::Rules>,
    bytes: &[u8],
    sample_path: Option<&Path>,
) -> io::Result<ScanOutcome> {
    match tier {
        ScannerTier::InProcess => {
            let rules = compiled.expect("inprocess tier requires compiled rules");
            Ok(crate::scan::scan_bytes(rules, bytes))
        }
        ScannerTier::Subprocess => {
            let path = match sample_path {
                Some(p) => p,
                None => return Err(io::Error::other("subprocess tier requires a sample path")),
            };
            scan_subprocess(sources, path, crate::scan::SCAN_TIMEOUT, 1024 * 1024).await
        }
        ScannerTier::Gvisor => {
            let path = match sample_path {
                Some(p) => p,
                None => return Err(io::Error::other("gvisor tier requires a sample path")),
            };
            scan_gvisor(sources, path, crate::scan::SCAN_TIMEOUT, 1024 * 1024).await
        }
    }
}

/// Minimum isolation required for scanning. When set to `gvisor`,
/// subprocess/inprocess tiers are rejected for the call site that checks.
pub fn min_tier_from_env() -> Option<ScannerTier> {
    match std::env::var("CORPUS_MIN_SCANNER_TIER").as_deref() {
        Ok("gvisor") => Some(ScannerTier::Gvisor),
        Ok("subprocess") => Some(ScannerTier::Subprocess),
        _ => None,
    }
}

/// Return an error string if `tier` is weaker than the configured minimum.
pub fn check_min_tier(tier: ScannerTier) -> Option<String> {
    match min_tier_from_env() {
        Some(ScannerTier::Gvisor) if tier != ScannerTier::Gvisor => Some(
            "CORPUS_MIN_SCANNER_TIER=gvisor requires CORPUS_SCANNER_TIER=gvisor \
             (subprocess/seatbelt is not a hostile-malware boundary)"
                .into(),
        ),
        Some(ScannerTier::Subprocess) if tier == ScannerTier::InProcess => {
            Some("CORPUS_MIN_SCANNER_TIER=subprocess rejects inprocess scans".into())
        }
        _ => None,
    }
}

/// Run corpus-scanner under gVisor via `runsc` or `docker --runtime=runsc`.
///
/// Host prerequisites (Linux): gVisor `runsc` installed and either on PATH
/// or registered as a Docker runtime. See docs/deploy.md.
async fn scan_gvisor(
    rules: &[(String, String)],
    sample_path: &Path,
    timeout: Duration,
    output_cap: usize,
) -> io::Result<ScanOutcome> {
    let scanner = scanner_binary();
    if !scanner.exists() {
        return Err(io::Error::other(format!(
            "corpus-scanner binary not found at {}",
            scanner.display()
        )));
    }
    let job = serde_json::json!({
        "rules": rules,
        "sample_path": "/sample/artifact",
    });
    let sample_dir = sample_path
        .parent()
        .ok_or_else(|| io::Error::other("sample path has no parent"))?;
    let sample_name = sample_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| io::Error::other("sample file name invalid"))?;

    // Prefer bare runsc (OCI runtime) when present; else docker runtime.
    if which_on_path("runsc") {
        return run_via_runsc(
            &scanner,
            sample_dir,
            sample_name,
            &job.to_string(),
            timeout,
            output_cap,
        )
        .await;
    }
    if which_on_path("docker") {
        return run_via_docker_runsc(&scanner, sample_path, &job.to_string(), timeout, output_cap)
            .await;
    }
    Err(io::Error::other(
        "gvisor tier: neither `runsc` nor `docker` found on PATH; \
         install gVisor on a Linux host (docs/deploy.md)",
    ))
}

fn which_on_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|p| {
                let c = p.join(bin);
                c.is_file()
            })
        })
        .unwrap_or(false)
}

async fn run_via_docker_runsc(
    scanner: &Path,
    sample_path: &Path,
    job_json: &str,
    timeout: Duration,
    output_cap: usize,
) -> io::Result<ScanOutcome> {
    // docker run --rm --runtime=runsc -i \
    //   -v scanner:/scanner:ro -v sample:/sample:ro \
    //   --network=none gcr.io/distroless/static-debian12 \
    //   /scanner  — we use a minimal approach: host-mounted binaries.
    let sample_dir = sample_path.parent().unwrap_or(Path::new("/"));
    let sample_name = sample_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("artifact");
    let scanner_dir = scanner.parent().unwrap_or(Path::new("/"));
    let scanner_name = scanner
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("corpus-scanner");

    // Probe runtime first.
    let probe = tokio::process::Command::new("docker")
        .args(["info", "--format", "{{.Runtimes}}"])
        .output()
        .await
        .map_err(|e| io::Error::other(format!("docker info: {e}")))?;
    let runtimes = String::from_utf8_lossy(&probe.stdout);
    if !runtimes.contains("runsc") {
        return Err(io::Error::other(format!(
            "docker has no runsc runtime (runtimes={}); install gVisor and \
             register runsc (docs/deploy.md)",
            runtimes.trim()
        )));
    }

    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run",
        "--rm",
        "-i",
        "--runtime=runsc",
        "--network=none",
        "-v",
    ])
    .arg(format!("{}:/scanner:ro", scanner_dir.display()))
    .arg("-v")
    .arg(format!("{}:/sample:ro", sample_dir.display()))
    // Use the host's scanner as entrypoint via a generic image that can
    // execute a static/host binary is hard; instead mount and use alpine.
    .args(["alpine:3.20", &format!("/scanner/{scanner_name}")]);
    // Rewrite job to container paths.
    let job = job_json.replace(
        &sample_path.display().to_string(),
        &format!("/sample/{sample_name}"),
    );
    // Also force sample_path key if JSON used absolute path already handled.
    let job = if job.contains("/sample/") {
        job
    } else {
        serde_json::json!({
            "rules": serde_json::from_str::<serde_json::Value>(job_json)
                .ok()
                .and_then(|v| v.get("rules").cloned())
                .unwrap_or_default(),
            "sample_path": format!("/sample/{sample_name}"),
        })
        .to_string()
    };

    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let job_bytes = job.into_bytes();
    let write_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(&job_bytes).await;
        let _ = stdin.shutdown().await;
    });
    let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(res) => res?,
        Err(_) => {
            let _ = write_task.await;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("gvisor scan exceeded {}ms", timeout.as_millis()),
            ));
        }
    };
    let _ = write_task.await;
    decode_helper_output(output, output_cap)
}

async fn run_via_runsc(
    scanner: &Path,
    sample_dir: &Path,
    sample_name: &str,
    job_json: &str,
    timeout: Duration,
    output_cap: usize,
) -> io::Result<ScanOutcome> {
    // Direct runsc do rootless is complex (needs OCI bundle). Prefer docker
    // path; bare runsc without bundle still fails closed with a clear error
    // unless CORPUS_RUNSC_BUNDLE is set.
    if let Ok(bundle) = std::env::var("CORPUS_RUNSC_BUNDLE") {
        let mut cmd = tokio::process::Command::new("runsc");
        cmd.args(["--network=none", "run", "-bundle", &bundle, "corpus-scan"]);
        let _ = (
            scanner,
            sample_dir,
            sample_name,
            job_json,
            timeout,
            output_cap,
        );
        return Err(io::Error::other(format!(
            "runsc bundle mode configured ({bundle}) but OCI bundle execution \
             is not wired in this build; use docker --runtime=runsc"
        )));
    }
    // Fall through message: try docker if available.
    if which_on_path("docker") {
        return run_via_docker_runsc(
            scanner,
            &sample_dir.join(sample_name),
            job_json,
            timeout,
            output_cap,
        )
        .await;
    }
    Err(io::Error::other(
        "runsc is on PATH but CORPUS_RUNSC_BUNDLE is unset and docker is \
         unavailable; register runsc as a Docker runtime (docs/deploy.md)",
    ))
}

fn decode_helper_output(
    output: std::process::Output,
    output_cap: usize,
) -> io::Result<ScanOutcome> {
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "scanner exited with {}",
            output.status
        )));
    }
    if output.stdout.len() > output_cap {
        return Err(io::Error::other(format!(
            "scanner output exceeded {output_cap} byte cap"
        )));
    }
    #[derive(serde::Deserialize)]
    struct Reply {
        engine_version: Option<String>,
        #[serde(flatten)]
        scan: ScanOutcome,
    }
    let reply: Reply = serde_json::from_slice(&output.stdout)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let version = reply.engine_version.as_deref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "scanner did not report its engine version",
        )
    })?;
    if version != crate::ENGINE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "scanner engine is {version}, server requires {}",
                crate::ENGINE_VERSION
            ),
        ));
    }
    Ok(reply.scan)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str =
        r#"rule SandboxMarker { strings: $m = "CORPUS_SANDBOX_MARKER" condition: $m }"#;

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_allows_the_scanner_without_reading_its_neighbor() {
        let samples = tempfile::tempdir().unwrap();
        let sample = samples.path().join("sample.bin");
        std::fs::write(&sample, b"sample").unwrap();
        let binaries = tempfile::tempdir().unwrap();
        let scanner = binaries.path().join("scanner");
        let neighbor = binaries.path().join("unrelated-secret");
        std::fs::write(&scanner, b"scanner").unwrap();
        std::fs::write(&neighbor, b"private").unwrap();
        let sample_dir = samples.path().to_path_buf();
        // Restrict this disposable thread only. The test runner and the
        // parent-owned temporary-directory cleanup remain unrestricted.
        let status = std::thread::spawn(move || {
            let status = apply_landlock(&sample_dir, &scanner).unwrap();
            if status.ruleset == landlock::RulesetStatus::FullyEnforced {
                assert_eq!(std::fs::read(scanner).unwrap(), b"scanner");
                assert_eq!(std::fs::read(sample).unwrap(), b"sample");
                assert_eq!(
                    std::fs::read(neighbor).unwrap_err().kind(),
                    std::io::ErrorKind::PermissionDenied,
                );
            }
            status.ruleset
        })
        .join()
        .unwrap();
        // The production boundary deliberately supports kernels without
        // Landlock. Record which branch ran instead of claiming enforcement.
        // Keep the capability result visible even when the test harness
        // captures successful test output in CI.
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "landlock neighbor boundary: {status:?}");
    }

    #[tokio::test]
    async fn subprocess_scan_matches_and_isolated_run() {
        let dir = tempfile::tempdir().unwrap();
        let sample = dir.path().join("sample.bin");
        std::fs::write(&sample, b"payload CORPUS_SANDBOX_MARKER tail").unwrap();
        let scanner = scanner_binary();
        assert!(
            scanner.is_file(),
            "corpus-scanner binary is required; run cargo build -p corpus-scanner --bin corpus-scanner or set CORPUS_SCANNER_BIN to its absolute path"
        );
        let outcome = scan_subprocess(
            &[("default".into(), RULE.into())],
            &sample,
            Duration::from_secs(15),
            1024 * 1024,
        )
        .await
        .unwrap();
        assert_eq!(outcome.status, crate::scan::ScanStatus::Matched);
        assert_eq!(outcome.matches[0].rule_id, "SandboxMarker");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn subprocess_rejects_legacy_and_mismatched_helpers() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sample = dir.path().join("sample.bin");
        std::fs::write(&sample, b"payload CORPUS_SANDBOX_MARKER tail").unwrap();
        let scanner = dir.path().join("scanner");
        let job = serde_json::json!({"rules": [["default", RULE]], "sample_path": sample});
        for (version, expected) in [
            (None, "scanner did not report its engine version"),
            (Some("yara-x-1.23.0"), "scanner engine is yara-x-1.23.0"),
        ] {
            let mut reply = serde_json::json!({
                "status": "matched",
                "matches": [{"rule_id": "SandboxMarker", "namespace": "default", "patterns": []}],
                "duration_ms": 0,
                "error_code": null,
            });
            if let Some(version) = version {
                reply["engine_version"] = version.into();
            }
            std::fs::write(&scanner, format!("#!/bin/sh\nprintf '%s' '{reply}'\n")).unwrap();
            std::fs::set_permissions(&scanner, std::fs::Permissions::from_mode(0o700)).unwrap();
            let err = run_sandboxed(
                &scanner,
                &sample,
                &job.to_string(),
                Duration::from_secs(15),
                1024 * 1024,
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains(expected), "{err}");
        }
    }

    #[tokio::test]
    async fn timeout_kills_runaway() {
        let dir = tempfile::tempdir().unwrap();
        let sample = dir.path().join("sample.bin");
        std::fs::write(&sample, b"x").unwrap();
        let scanner = scanner_binary();
        assert!(
            scanner.is_file(),
            "corpus-scanner binary is required; run cargo build -p corpus-scanner --bin corpus-scanner or set CORPUS_SCANNER_BIN to its absolute path"
        );
        let job = serde_json::json!({
            "rules": [["default", RULE]],
            "sample_path": sample,
            "sleep_ms": 10000,
        });
        let error = run_sandboxed(
            &scanner,
            &sample,
            &job.to_string(),
            Duration::from_millis(500),
            1024 * 1024,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
