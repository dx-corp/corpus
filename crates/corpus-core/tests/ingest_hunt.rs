//! Integration tests for announce/finalize and retro-hunt execution.
//! Gated on `CORPUS_TEST_DATABASE_URL`.

use corpus_core::cas::FsCas;
use corpus_core::dto::{
    AnnounceDisposition, AnnounceRequest, FinalizeRequest, OccurrenceInfo, TenantCreateRequest,
};
use corpus_core::{analyst, db, hash, hunts, ingest, registry, report, tenant};
use uuid::Uuid;

const MARKER: &[u8] = b"prefix CORPUS_DEMO_MARKER_STRING suffix";
const RULE: &str = r#"rule CorpusDemoMarker {
  strings:
    $m = "CORPUS_DEMO_MARKER_STRING"
  condition:
    $m
}"#;

fn occ(path: &str, seq: i64, agent: Uuid, boot: Uuid) -> OccurrenceInfo {
    OccurrenceInfo {
        host_name: "test-host".into(),
        agent_id: agent,
        boot_id: boot,
        agent_sequence: seq,
        path: path.into(),
        observed_at: chrono::Utc::now(),
        file_size: 0, // caller-independent; tests set sizes explicitly where needed
        file_mtime: None,
        capture_reason: "cli_import".into(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn import_bytes(
    pool: &sqlx::PgPool,
    cas: &FsCas,
    tenant_id: Uuid,
    path: &str,
    bytes: &[u8],
    seq: i64,
    agent: Uuid,
    boot: Uuid,
) -> (String, AnnounceDisposition) {
    let sha = hash::sha256_hex(bytes);
    let mut o = occ(path, seq, agent, boot);
    o.file_size = bytes.len() as i64;
    let ann = ingest::announce(
        pool,
        tenant_id,
        &AnnounceRequest {
            sha256: sha.clone(),
            size_bytes: bytes.len() as i64,
            occurrence: Some(o.clone()),
        },
    )
    .await
    .unwrap();
    if ann.disposition == AnnounceDisposition::UploadRequired {
        let upload_id = ann.upload_id.unwrap();
        ingest::stage_upload(pool, cas, tenant_id, upload_id, bytes)
            .await
            .unwrap();
        ingest::finalize(
            pool,
            cas,
            tenant_id,
            &FinalizeRequest {
                upload_id,
                sha256: sha.clone(),
                size_bytes: bytes.len() as i64,
                occurrence: Some(o),
                scope: None,
                provenance: None,
            },
        )
        .await
        .unwrap();
    }
    (sha, ann.disposition)
}

async fn fresh_tenant(pool: &sqlx::PgPool, label: &str) -> Uuid {
    let slug = format!("t-{}", &Uuid::new_v4().to_string()[..8]);
    tenant::create_tenant(
        pool,
        &TenantCreateRequest {
            slug,
            name: label.into(),
        },
    )
    .await
    .unwrap()
    .id
}

/// Regression (M9 review): cached terminal states (timeout/error) must
/// still count on rerun. A hunt that completed PARTIAL must stay PARTIAL
/// on rerun with the same counters — before the fix, cached timeout/error
/// rows were skipped by the rerun counters and the hunt was relabeled
/// COMPLETED.
#[tokio::test]
async fn hunt_rerun_counts_cached_timeout_and_error() {
    let Ok(url) = std::env::var("CORPUS_TEST_DATABASE_URL") else {
        eprintln!("CORPUS_TEST_DATABASE_URL unset; skipping integration test");
        return;
    };
    let pool = db::connect(&url).await.unwrap();
    db::migrate(&pool).await.unwrap();
    let cas_dir = tempfile::tempdir().unwrap();
    let cas = FsCas::new(cas_dir.path()).unwrap();
    let tenant_id = fresh_tenant(&pool, "partial-rerun").await;
    let agent = Uuid::new_v4();
    let boot = Uuid::new_v4();

    // Two artifacts: A will error at scan time (CAS object deleted), B
    // gets a seeded "timeout" cache row.
    let (_sha_a, _) = import_bytes(
        &pool,
        &cas,
        tenant_id,
        "/import/a.bin",
        b"artifact A bytes",
        1,
        agent,
        boot,
    )
    .await;
    let (sha_b, _) = import_bytes(
        &pool,
        &cas,
        tenant_id,
        "/import/b.bin",
        b"artifact B bytes",
        2,
        agent,
        boot,
    )
    .await;

    // Inactive bundle: no forward coverage interferes with the setup.
    let rule = registry::create_rule(
        &pool,
        tenant_id,
        r#"rule RerunMarker { strings: $m = "NO_SUCH_MARKER_RERUN" condition: $m }"#,
    )
    .await
    .unwrap();
    let bundle = registry::publish_bundle(&pool, tenant_id, &[rule.id], false)
        .await
        .unwrap();

    // Seed a cached TIMEOUT for B (as if an earlier scan timed out).
    let key = corpus_core::scan::ScanCacheKey::new(
        tenant_id,
        hash::hex_to_raw(&sha_b).unwrap(),
        &bundle.digest,
    );
    sqlx::query(
        "INSERT INTO scan_cache
         (tenant_id, artifact_sha256, rule_bundle_digest, engine_version, scan_config_digest,
          status, matched_rule_ids, duration_ms, error_code, created_at)
         VALUES ($1,$2,$3,$4,$5,'timeout','[]',10000,'scan exceeded timeout', now())",
    )
    .bind(key.tenant_id)
    .bind(&key.artifact_sha256)
    .bind(&key.rule_bundle_digest)
    .bind(&key.engine_version)
    .bind(&key.scan_config_digest)
    .execute(&pool)
    .await
    .unwrap();

    // A's CAS object disappears: the fresh scan errors terminally.
    let object_key: String = sqlx::query_scalar(
        "SELECT object_key FROM artifact WHERE tenant_id = $1 AND sha256 = decode($2,'hex')",
    )
    .bind(tenant_id)
    .bind(hash::sha256_hex(b"artifact A bytes"))
    .fetch_one(&pool)
    .await
    .unwrap();
    std::fs::remove_file(cas.root().join(&object_key)).unwrap();

    let hunt = hunts::create_hunt(&pool, tenant_id, &bundle.digest)
        .await
        .unwrap();
    let first = hunts::run_hunt(&pool, &cas, tenant_id, hunt.id)
        .await
        .unwrap();
    assert_eq!(first.state, "COMPLETED_PARTIAL");
    assert_eq!(first.timed_out, 1, "cached timeout must count on first run");
    assert_eq!(first.failed, 1, "fresh CAS-read error must count");
    assert_eq!(first.scanned, 0);
    assert_eq!(first.cache_hits, 1);

    // Rerun: everything is cached now. Counters must be IDENTICAL and the
    // state must stay COMPLETED_PARTIAL.
    let second = hunts::run_hunt(&pool, &cas, tenant_id, hunt.id)
        .await
        .unwrap();
    assert_eq!(
        second.state, "COMPLETED_PARTIAL",
        "cached timeout/error must preserve PARTIAL status on rerun"
    );
    assert_eq!(second.timed_out, 1);
    assert_eq!(second.failed, 1);
    assert_eq!(second.scanned, 0);
    assert_eq!(second.cache_hits, 2, "rerun is a pure cache replay");
    assert_eq!(second.planned_artifacts, 2);

    let report = report::by_hunt(&pool, tenant_id, hunt.id, false)
        .await
        .unwrap();
    assert!(report.artifacts.is_empty());
    assert!(
        report.attestation.is_none(),
        "partial coverage cannot prove absence"
    );
    let investigation = corpus_core::investigate::by_hunt(&pool, tenant_id, hunt.id)
        .await
        .unwrap();
    assert!(investigation.blast_radius.attestation.is_none());
    assert!(investigation.executive_summary.contains("full coverage"));
    assert!(investigation.recommended_actions.is_empty());
}

/// Regression (M9 review): the dropper heuristic keys on the candidate's
/// FIRST observation per host. A candidate whose first observation is old
/// but which has a later occurrence inside the seed window must NOT match.
#[tokio::test]
async fn dropper_requires_first_observation_in_window() {
    let Ok(url) = std::env::var("CORPUS_TEST_DATABASE_URL") else {
        eprintln!("CORPUS_TEST_DATABASE_URL unset; skipping integration test");
        return;
    };
    let pool = db::connect(&url).await.unwrap();
    db::migrate(&pool).await.unwrap();
    let cas_dir = tempfile::tempdir().unwrap();
    let cas = FsCas::new(cas_dir.path()).unwrap();
    let tenant_id = fresh_tenant(&pool, "dropper-first-obs").await;
    let agent = Uuid::new_v4();
    let boot = Uuid::new_v4();

    let t0 = chrono::DateTime::parse_from_rfc3339("2024-06-01T10:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let h = chrono::Duration::hours(1);

    // Seed on host1 @ t0.
    let seed_bytes = b"dropper seed bytes";
    let seed_sha = hash::sha256_hex(seed_bytes);
    let mut o = occ("/tmp/seed.exe", 1, agent, boot);
    o.observed_at = t0;
    o.file_size = seed_bytes.len() as i64;
    import_bytes_at(&pool, &cas, tenant_id, seed_bytes, o).await;

    // Recidivist: first observed 48h BEFORE the seed (out of window), but
    // re-observed 1h after the seed (inside the window). Must NOT match.
    let old_bytes = b"recidivist bytes";
    let old_sha = hash::sha256_hex(old_bytes);
    let mut o = occ("/opt/recidivist.so", 2, agent, boot);
    o.observed_at = t0 - chrono::Duration::hours(48);
    o.file_size = old_bytes.len() as i64;
    import_bytes_at(&pool, &cas, tenant_id, old_bytes, o.clone()).await;
    let mut o2 = o.clone();
    o2.observed_at = t0 + h;
    o2.agent_sequence = 3;
    import_bytes_at(&pool, &cas, tenant_id, old_bytes, o2).await;

    // Positive control: genuinely first observed inside the window.
    let new_bytes = b"fresh dropped payload";
    let new_sha = hash::sha256_hex(new_bytes);
    let mut o = occ("/tmp/dropped.dll", 4, agent, boot);
    o.observed_at = t0 + h;
    o.file_size = new_bytes.len() as i64;
    import_bytes_at(&pool, &cas, tenant_id, new_bytes, o).await;

    let droppers = analyst::dropper_candidates(&pool, tenant_id, &seed_sha, 5, 24, 50)
        .await
        .unwrap();
    let shas: Vec<&str> = droppers.iter().map(|d| d.sha256.as_str()).collect();
    assert!(
        shas.contains(&new_sha.as_str()),
        "first-observed-in-window candidate must match: {shas:?}"
    );
    assert!(
        !shas.contains(&old_sha.as_str()),
        "candidate with an old first observation must NOT match on a later occurrence"
    );
}

#[tokio::test]
async fn clean_replay_distinguishes_retained_matches_from_execution_results() {
    let Ok(url) = std::env::var("CORPUS_TEST_DATABASE_URL") else {
        eprintln!("CORPUS_TEST_DATABASE_URL unset; skipping integration test");
        return;
    };
    let pool = db::connect(&url).await.unwrap();
    db::migrate(&pool).await.unwrap();
    let cas_dir = tempfile::tempdir().unwrap();
    let cas = FsCas::new(cas_dir.path()).unwrap();
    let tenant_id = fresh_tenant(&pool, "retained-replay-evidence").await;
    let rule = registry::create_rule(&pool, tenant_id, RULE).await.unwrap();
    let bundle = registry::publish_bundle(&pool, tenant_id, &[rule.id], false)
        .await
        .unwrap();
    let (sha, _) = import_bytes(
        &pool,
        &cas,
        tenant_id,
        "/clean",
        b"clean synthetic bytes",
        1,
        Uuid::new_v4(),
        Uuid::new_v4(),
    )
    .await;
    let hunt = hunts::create_hunt(&pool, tenant_id, &bundle.digest)
        .await
        .unwrap();
    // Seed a retained positive to model a legacy helper verdict for these bytes.
    sqlx::query(
        "INSERT INTO hunt_match
            (hunt_id, tenant_id, artifact_id, rule_id, engine_version, match_summary, created_at)
         SELECT $1, tenant_id, id, 'CorpusDemoMarker', $4, '{}', now()
         FROM artifact WHERE tenant_id = $2 AND sha256 = decode($3, 'hex')",
    )
    .bind(hunt.id)
    .bind(tenant_id)
    .bind(&sha)
    .bind(corpus_core::ENGINE_VERSION)
    .execute(&pool)
    .await
    .unwrap();

    let replay = hunts::run_hunt(&pool, &cas, tenant_id, hunt.id)
        .await
        .unwrap();
    assert_eq!(replay.state, "COMPLETED");
    assert_eq!(replay.scanned, 1);
    assert_eq!(replay.matched, 0);
    let blast = report::by_hunt(&pool, tenant_id, hunt.id, false)
        .await
        .unwrap();
    assert_eq!(blast.artifacts.len(), 1);
    assert_eq!(blast.artifacts[0].sha256, sha);
    assert_eq!(blast.artifacts[0].matched_rules, ["CorpusDemoMarker"]);
    assert!(blast.attestation.is_none());
    let json = serde_json::to_value(&blast).unwrap();
    assert_eq!(
        json["hunt_match_evidence"],
        serde_json::json!({
            "retained_rule_matches": 1,
            "latest_execution_rule_matches": 0
        })
    );

    let investigation = corpus_core::investigate::by_hunt(&pool, tenant_id, hunt.id)
        .await
        .unwrap();
    assert!(investigation.blast_radius.attestation.is_none());
    assert!(
        investigation
            .executive_summary
            .contains("Retained hunt matches")
    );
    assert!(
        investigation
            .executive_summary
            .contains("latest fully covered execution was 0")
    );
}

#[tokio::test]
async fn engine_upgrade_keeps_historical_hunts_readable() {
    let Ok(url) = std::env::var("CORPUS_TEST_DATABASE_URL") else {
        eprintln!("CORPUS_TEST_DATABASE_URL unset; skipping integration test");
        return;
    };
    let pool = db::connect(&url).await.unwrap();
    db::migrate(&pool).await.unwrap();
    let cas_dir = tempfile::tempdir().unwrap();
    let cas = FsCas::new(cas_dir.path()).unwrap();
    let tenant_id = fresh_tenant(&pool, "hunt-engine-upgrade").await;
    let agent = Uuid::new_v4();
    let boot = Uuid::new_v4();
    let rule = registry::create_rule(&pool, tenant_id, RULE).await.unwrap();
    let bundle = registry::publish_bundle(&pool, tenant_id, &[rule.id], true)
        .await
        .unwrap();
    let (historical_sha, _) =
        import_bytes(&pool, &cas, tenant_id, "/old", MARKER, 1, agent, boot).await;
    let old_retro = hunts::create_hunt(&pool, tenant_id, &bundle.digest)
        .await
        .unwrap();
    let old_retro = hunts::run_hunt(&pool, &cas, tenant_id, old_retro.id)
        .await
        .unwrap();
    assert_eq!(old_retro.matched, 1);

    // Represent the historical bundle and results as they were stored by the old engine.
    let old_engine = "yara-x-1.23.0";
    let old_digest = "previous-engine-bundle";
    sqlx::query("UPDATE rule_bundle SET engine_version = $2, digest = $3 WHERE id = $1")
        .bind(bundle.id)
        .bind(old_engine)
        .bind(old_digest)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE hunt SET bundle_digest = $3 WHERE tenant_id = $1 AND bundle_id = $2")
        .bind(tenant_id)
        .bind(bundle.id)
        .bind(old_digest)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE hunt_match SET engine_version = $2 WHERE tenant_id = $1")
        .bind(tenant_id)
        .bind(old_engine)
        .execute(&pool)
        .await
        .unwrap();

    use corpus_core::error::Error;
    assert!(matches!(
        hunts::create_hunt(&pool, tenant_id, old_digest).await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        hunts::enqueue_hunt(&pool, tenant_id, old_retro.id).await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        hunts::execute_hunt(&pool, &cas, tenant_id, old_retro.id).await,
        Err(Error::Conflict(_))
    ));
    let historical = report::by_hunt(&pool, tenant_id, old_retro.id, false)
        .await
        .unwrap();
    assert_eq!(historical.artifacts.len(), 1);
    assert_eq!(historical.artifacts[0].sha256, historical_sha);
    let old_retro = hunts::get_hunt(&pool, tenant_id, old_retro.id)
        .await
        .unwrap();
    assert_eq!(
        (old_retro.state.as_str(), old_retro.matched),
        ("COMPLETED", 1)
    );

    let replacement = registry::publish_bundle(&pool, tenant_id, &[rule.id], true)
        .await
        .unwrap();
    assert_ne!(replacement.id, bundle.id);
    assert_eq!(replacement.engine_version, corpus_core::ENGINE_VERSION);
    import_bytes(
        &pool,
        &cas,
        tenant_id,
        "/new",
        b"new CORPUS_DEMO_MARKER_STRING",
        2,
        agent,
        boot,
    )
    .await;
    let forward: Vec<(String, String)> = sqlx::query_as(
        "SELECT h.bundle_digest, m.engine_version
         FROM hunt_match m JOIN hunt h ON h.id = m.hunt_id
         WHERE m.tenant_id = $1 AND h.kind = 'forward'
         ORDER BY m.created_at",
    )
    .bind(tenant_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        forward,
        [
            (old_digest.to_string(), old_engine.to_string()),
            (replacement.digest, replacement.engine_version),
        ]
    );
    let wrong_engine_cache: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_cache WHERE tenant_id = $1 AND rule_bundle_digest = $2",
    )
    .bind(tenant_id)
    .bind(old_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(wrong_engine_cache, 0);
}

/// import_bytes with a caller-controlled occurrence (custom observed_at).
async fn import_bytes_at(
    pool: &sqlx::PgPool,
    cas: &FsCas,
    tenant_id: Uuid,
    bytes: &[u8],
    o: OccurrenceInfo,
) {
    let sha = hash::sha256_hex(bytes);
    let ann = ingest::announce(
        pool,
        tenant_id,
        &AnnounceRequest {
            sha256: sha.clone(),
            size_bytes: bytes.len() as i64,
            occurrence: Some(o.clone()),
        },
    )
    .await
    .unwrap();
    if ann.disposition == AnnounceDisposition::UploadRequired {
        let upload_id = ann.upload_id.unwrap();
        ingest::stage_upload(pool, cas, tenant_id, upload_id, bytes)
            .await
            .unwrap();
        ingest::finalize(
            pool,
            cas,
            tenant_id,
            &FinalizeRequest {
                upload_id,
                sha256: sha.clone(),
                size_bytes: bytes.len() as i64,
                occurrence: Some(o),
                scope: None,
                provenance: None,
            },
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn ingest_hunt_and_blast_radius_end_to_end() {
    let Ok(url) = std::env::var("CORPUS_TEST_DATABASE_URL") else {
        eprintln!("CORPUS_TEST_DATABASE_URL unset; skipping integration test");
        return;
    };
    let pool = db::connect(&url).await.unwrap();
    db::migrate(&pool).await.unwrap();
    let cas_dir = tempfile::tempdir().unwrap();
    let cas = FsCas::new(cas_dir.path()).unwrap();
    let tenant_id = fresh_tenant(&pool, "primary").await;
    let agent = Uuid::new_v4();
    let boot = Uuid::new_v4();

    // Default tenant must exist and resolve as active.
    let default = tenant::resolve_active_tenant(&pool, None).await.unwrap();
    assert_eq!(default, corpus_core::DEFAULT_TENANT);
    let by_slug = tenant::resolve_active_tenant(&pool, Some("default"))
        .await
        .unwrap();
    assert_eq!(by_slug, corpus_core::DEFAULT_TENANT);
    assert!(
        tenant::resolve_active_tenant(&pool, Some("no-such-tenant"))
            .await
            .is_err()
    );

    // --- import two files: one marker carrier, one plain binary
    let (marker_sha, disp) = import_bytes(
        &pool,
        &cas,
        tenant_id,
        "/import/marker.txt",
        MARKER,
        1,
        agent,
        boot,
    )
    .await;
    assert_eq!(disp, AnnounceDisposition::UploadRequired);
    let (_, disp) = import_bytes(
        &pool,
        &cas,
        tenant_id,
        "/import/plain.bin",
        b"\x7fELF\x02plain",
        2,
        agent,
        boot,
    )
    .await;
    assert_eq!(disp, AnnounceDisposition::UploadRequired);

    // --- re-import: dedup hit must still record occurrence + capture attempt
    let (_, disp) = import_bytes(
        &pool,
        &cas,
        tenant_id,
        "/import/marker-copy.txt",
        MARKER,
        3,
        agent,
        boot,
    )
    .await;
    assert_eq!(disp, AnnounceDisposition::AlreadyPresent);
    let occ_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM occurrence_event WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(occ_count, 3);
    let attempts: Vec<(String,)> = sqlx::query_as(
        "SELECT terminal_outcome FROM capture_attempt WHERE tenant_id = $1 ORDER BY observed_at",
    )
    .bind(tenant_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        attempts
            .iter()
            .any(|a| a.0 == ingest::OUTCOME_ALREADY_PRESENT)
    );
    assert_eq!(
        attempts
            .iter()
            .filter(|a| a.0 == ingest::OUTCOME_CAPTURED)
            .count(),
        2
    );

    // --- hash mismatch must be rejected and leave no artifact row
    let bad = b"different bytes entirely";
    let wrong_sha = hash::sha256_hex(b"claimed bytes");
    let mut o = occ("/import/evil.bin", 4, agent, boot);
    o.file_size = bad.len() as i64;
    let ann = ingest::announce(
        &pool,
        tenant_id,
        &AnnounceRequest {
            sha256: wrong_sha.clone(),
            size_bytes: bad.len() as i64,
            occurrence: Some(o.clone()),
        },
    )
    .await
    .unwrap();
    let upload_id = ann.upload_id.unwrap();
    ingest::stage_upload(&pool, &cas, tenant_id, upload_id, bad)
        .await
        .unwrap();
    let err = ingest::finalize(
        &pool,
        &cas,
        tenant_id,
        &FinalizeRequest {
            upload_id,
            sha256: wrong_sha.clone(),
            size_bytes: bad.len() as i64,
            occurrence: Some(o),
            scope: None,
            provenance: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        corpus_core::error::Error::HashMismatch { .. }
    ));
    let bad_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM artifact WHERE tenant_id = $1 AND sha256 = decode($2, 'hex')",
    )
    .bind(tenant_id)
    .bind(&wrong_sha)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bad_rows, 0);
    let mismatch_recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM capture_attempt WHERE tenant_id = $1 AND terminal_outcome = 'HASH_MISMATCH'",
    )
    .bind(tenant_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(mismatch_recorded, 1);

    // --- rule + bundle publish (forward coverage active)
    let rule = registry::create_rule(&pool, tenant_id, RULE).await.unwrap();
    assert_eq!(rule.stable_id, "CorpusDemoMarker");
    let bundle = registry::publish_bundle(&pool, tenant_id, &[rule.id], true)
        .await
        .unwrap();
    assert!(bundle.active);
    // republishing the same rule set must yield the same digest
    let bundle2 = registry::publish_bundle(&pool, tenant_id, &[rule.id], true)
        .await
        .unwrap();
    assert_eq!(bundle.digest, bundle2.digest);

    // --- retro hunt, twice: second run must be a pure cache replay
    let hunt = hunts::create_hunt(&pool, tenant_id, &bundle.digest)
        .await
        .unwrap();
    let hunt = hunts::run_hunt(&pool, &cas, tenant_id, hunt.id)
        .await
        .unwrap();
    assert_eq!(hunt.state, "COMPLETED");
    assert_eq!(hunt.planned_artifacts, 2);
    assert_eq!(hunt.scanned, 2);
    assert_eq!(hunt.matched, 1);
    let pinned_watermark = hunt.corpus_watermark;

    let hunt2 = hunts::run_hunt(&pool, &cas, tenant_id, hunt.id)
        .await
        .unwrap();
    assert_eq!(hunt2.state, "COMPLETED");
    assert_eq!(hunt2.cache_hits, 2, "second run must not reread bytes");
    assert_eq!(hunt2.scanned, 0);
    assert_eq!(
        hunt2.corpus_watermark, pinned_watermark,
        "re-run must keep the original corpus watermark"
    );

    // idempotency: no duplicate match rows
    let match_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM hunt_match WHERE tenant_id = $1 AND hunt_id = $2")
            .bind(tenant_id)
            .bind(hunt.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(match_count, 1);

    // --- forward coverage: new commit hits the active bundle's forward hunt
    // (novel bytes carrying the marker; identical bytes would be a dedup hit
    // and never reach finalize, by design)
    let (fwd_sha, _) = import_bytes(
        &pool,
        &cas,
        tenant_id,
        "/import/late-marker.txt",
        b"late arrival CORPUS_DEMO_MARKER_STRING tail",
        5,
        agent,
        boot,
    )
    .await;
    let forward_matches: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM hunt_match m JOIN hunt h ON h.id = m.hunt_id
         WHERE m.tenant_id = $1 AND h.kind = 'forward'",
    )
    .bind(tenant_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(forward_matches, 1);

    // Watermark is sticky: re-running the original hunt after a late commit
    // must not expand the planned set to include the new artifact.
    let hunt3 = hunts::run_hunt(&pool, &cas, tenant_id, hunt.id)
        .await
        .unwrap();
    assert_eq!(hunt3.planned_artifacts, 2);
    assert_eq!(hunt3.corpus_watermark, pinned_watermark);

    // --- blast radius by hunt and by exact hash
    let br = report::by_hunt(&pool, tenant_id, hunt.id, false)
        .await
        .unwrap();
    assert_eq!(br.artifacts.len(), 1);
    assert_eq!(br.artifacts[0].sha256, marker_sha);
    assert_eq!(br.artifacts[0].matched_rules, vec!["CorpusDemoMarker"]);
    assert_eq!(br.occurrences.len(), 2, "original + dedup-hit occurrence");
    assert_eq!(br.hosts.len(), 1);
    assert_eq!(br.hosts[0].host_name, "test-host");
    assert!(
        br.verification_state
            .contains("historical_observation_only")
    );

    let br2 = report::by_sha256(&pool, tenant_id, &fwd_sha, false)
        .await
        .unwrap();
    assert_eq!(br2.artifacts.len(), 1);
    assert_eq!(br2.occurrences.len(), 1);

    // --- multi-tenant isolation (invariant #3)
    let other_id = fresh_tenant(&pool, "other").await;
    // Other tenant cannot see artifacts/hashes from the primary tenant.
    let other_br = report::by_sha256(&pool, other_id, &marker_sha, false)
        .await
        .unwrap();
    assert!(other_br.artifacts.is_empty());
    assert!(other_br.occurrences.is_empty());
    assert!(
        registry::list_rules(&pool, other_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        registry::list_bundles(&pool, other_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(hunts::list_hunts(&pool, other_id).await.unwrap().is_empty());
    // Same SHA-256 is a distinct artifact under a different tenant (CAS keys
    // are tenant-namespaced; dedup is per-tenant).
    let (other_sha, disp) = import_bytes(
        &pool,
        &cas,
        other_id,
        "/import/marker.txt",
        MARKER,
        1,
        agent, // same agent identity is fine across tenants
        boot,
    )
    .await;
    assert_eq!(other_sha, marker_sha);
    assert_eq!(
        disp,
        AnnounceDisposition::UploadRequired,
        "dedup must not cross tenants"
    );
    // Primary tenant still has exactly two committed artifacts from the
    // original import set (late marker made three).
    let primary_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM artifact WHERE tenant_id = $1 AND storage_state = 'committed'",
    )
    .bind(tenant_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(primary_count, 3);
    let other_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM artifact WHERE tenant_id = $1 AND storage_state = 'committed'",
    )
    .bind(other_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(other_count, 1);
    // Cross-tenant hunt id lookup must 404.
    assert!(matches!(
        hunts::get_hunt(&pool, other_id, hunt.id).await.unwrap_err(),
        corpus_core::error::Error::NotFound(_)
    ));
}
