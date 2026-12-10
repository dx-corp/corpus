//! Single-node retro-hunt engine and forward coverage (spec 15).
//!
//! # Hunt lifecycle
//!
//! ```text
//! DRAFT → QUEUED → PLANNED → RUNNING → COMPLETED
//!                              └──────→ FAILED
//! ```
//!
//! 1. [`create_hunt`] binds a published rule bundle.
//! 2. Planning selects the artifact set (tenant watermark).
//! 3. Execution scans each artifact with YARA-X, using the scan result
//!    cache ([`crate::scan`]) keyed by `(artifact, bundle_digest, engine)`.
//! 4. Matches become detection events and hunt-match rows.
//!
//! # Forward coverage
//!
//! Separately from retro-hunts, newly ingested artifacts are scanned
//! against the **active** bundle so detection is continuous without a
//! full corpus walk.
//!
//! # Single-node scope
//!
//! M0/M3 run hunts in-process on one server. Horizontal fan-out is a
//! future concern; counters (`scanned`, `cache_hits`, `matched`, …) are
//! maintained for operator progress UIs.

use crate::cas::FsCas;
use crate::dto::HuntResponse;
use crate::error::{Error, Result};
use crate::registry;
use crate::scan::{self, ScanCacheKey, ScanStatus};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, sqlx::FromRow)]
/// DB projection of a hunt including progress counters.
pub struct HuntRow {
    pub id: Uuid,
    pub kind: String,
    pub bundle_id: Uuid,
    pub bundle_digest: String,
    pub state: String,
    pub corpus_watermark: Option<i64>,
    pub planned_artifacts: i64,
    pub scanned: i64,
    pub cache_hits: i64,
    pub matched: i64,
    pub timed_out: i64,
    pub failed: i64,
    pub error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

impl HuntRow {
    pub fn into_response(self) -> HuntResponse {
        HuntResponse {
            id: self.id,
            kind: self.kind,
            bundle_digest: self.bundle_digest,
            state: self.state,
            corpus_watermark: self.corpus_watermark,
            planned_artifacts: self.planned_artifacts,
            scanned: self.scanned,
            cache_hits: self.cache_hits,
            matched: self.matched,
            timed_out: self.timed_out,
            failed: self.failed,
            error: self.error,
            created_at: self.created_at,
            started_at: self.started_at,
            completed_at: self.completed_at,
        }
    }
}

macro_rules! hunt_columns {
    () => {
        "id, kind, bundle_id, bundle_digest, state, corpus_watermark,
         planned_artifacts, scanned, cache_hits, matched, timed_out, failed,
         error, created_at, started_at, completed_at"
    };
}

/// Create a DRAFT retro-hunt bound to a published bundle digest.
pub async fn create_hunt(
    pool: &PgPool,
    tenant_id: Uuid,
    bundle_digest: &str,
) -> Result<HuntResponse> {
    let bundle = registry::get_bundle(pool, tenant_id, bundle_digest).await?;
    require_bundle_engine(&bundle.engine_version)?;
    let id = Uuid::new_v4();
    let row = sqlx::query_as::<_, HuntRow>(concat!(
        "INSERT INTO hunt (id, tenant_id, kind, bundle_id, bundle_digest, state, created_at)
         VALUES ($1,$2,'retro',$3,$4,'DRAFT',$5)
         RETURNING ",
        hunt_columns!()
    ))
    .bind(id)
    .bind(tenant_id)
    .bind(bundle.id)
    .bind(bundle_digest)
    .bind(Utc::now())
    .fetch_one(pool)
    .await?;
    Ok(row.into_response())
}

/// Fetch hunt status counters for a tenant-scoped hunt id.
pub async fn get_hunt(pool: &PgPool, tenant_id: Uuid, hunt_id: Uuid) -> Result<HuntResponse> {
    let row = sqlx::query_as::<_, HuntRow>(concat!(
        "SELECT ",
        hunt_columns!(),
        " FROM hunt WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(hunt_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| Error::NotFound(format!("hunt {hunt_id}")))?;
    Ok(row.into_response())
}

/// List hunts for a tenant (newest first).
pub async fn list_hunts(pool: &PgPool, tenant_id: Uuid) -> Result<Vec<HuntResponse>> {
    let rows = sqlx::query_as::<_, HuntRow>(concat!(
        "SELECT ",
        hunt_columns!(),
        " FROM hunt WHERE tenant_id = $1 ORDER BY created_at"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(HuntRow::into_response).collect())
}

async fn set_state(pool: &PgPool, tenant_id: Uuid, hunt_id: Uuid, state: &str) -> Result<()> {
    sqlx::query("UPDATE hunt SET state = $3 WHERE id = $1 AND tenant_id = $2")
        .bind(hunt_id)
        .bind(tenant_id)
        .bind(state)
        .execute(pool)
        .await?;
    Ok(())
}

fn require_bundle_engine(engine_version: &str) -> Result<()> {
    if engine_version != crate::ENGINE_VERSION {
        return Err(Error::Conflict(format!(
            "bundle requires {engine_version}; this server runs {}. Publish the rules for this engine and create a new hunt.",
            crate::ENGINE_VERSION
        )));
    }
    Ok(())
}

async fn compatible_hunt_bundle(pool: &PgPool, tenant_id: Uuid, hunt_id: Uuid) -> Result<Uuid> {
    let (id, engine_version): (Uuid, String) = sqlx::query_as(
        "SELECT b.id, b.engine_version FROM hunt h
         JOIN rule_bundle b ON b.id = h.bundle_id AND b.tenant_id = h.tenant_id
         WHERE h.id = $1 AND h.tenant_id = $2",
    )
    .bind(hunt_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| Error::NotFound(format!("bundle for hunt {hunt_id}")))?;
    require_bundle_engine(&engine_version)?;
    Ok(id)
}

/// Insert one hunt match idempotently (invariant #8). Returns true if a new
/// row was committed.
async fn commit_match(
    pool: &PgPool,
    tenant_id: Uuid,
    hunt_id: Uuid,
    artifact_id: Uuid,
    rule_id: &str,
    match_summary: serde_json::Value,
) -> Result<bool> {
    let inserted: Option<(Uuid,)> = sqlx::query_as(
        "INSERT INTO hunt_match (hunt_id, tenant_id, artifact_id, rule_id, engine_version, match_summary, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT (hunt_id, artifact_id, rule_id) DO NOTHING
         RETURNING hunt_id",
    )
    .bind(hunt_id)
    .bind(tenant_id)
    .bind(artifact_id)
    .bind(rule_id)
    .bind(crate::ENGINE_VERSION)
    .bind(match_summary)
    .bind(Utc::now())
    .fetch_optional(pool)
    .await?;
    Ok(inserted.is_some())
}

/// Record a terminal scan result in the cache (spec 15.4).
async fn commit_cache_entry(
    pool: &PgPool,
    key: &ScanCacheKey,
    status: &str,
    matched_rule_ids: &[String],
    duration_ms: i64,
    error_code: Option<&str>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO scan_cache
         (tenant_id, artifact_sha256, rule_bundle_digest, engine_version, scan_config_digest,
          status, matched_rule_ids, duration_ms, error_code, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         ON CONFLICT (tenant_id, artifact_sha256, rule_bundle_digest, engine_version, scan_config_digest)
         DO NOTHING",
    )
    .bind(key.tenant_id)
    .bind(&key.artifact_sha256)
    .bind(&key.rule_bundle_digest)
    .bind(&key.engine_version)
    .bind(&key.scan_config_digest)
    .bind(status)
    .bind(serde_json::json!(matched_rule_ids))
    .bind(duration_ms)
    .bind(error_code)
    .bind(Utc::now())
    .execute(pool)
    .await?;
    Ok(())
}

struct CacheHit {
    status: String,
    matched_rule_ids: Vec<String>,
}

async fn cache_lookup(pool: &PgPool, key: &ScanCacheKey) -> Result<Option<CacheHit>> {
    let row: Option<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT status, matched_rule_ids FROM scan_cache
         WHERE tenant_id = $1 AND artifact_sha256 = $2 AND rule_bundle_digest = $3
           AND engine_version = $4 AND scan_config_digest = $5",
    )
    .bind(key.tenant_id)
    .bind(&key.artifact_sha256)
    .bind(&key.rule_bundle_digest)
    .bind(&key.engine_version)
    .bind(&key.scan_config_digest)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(status, ids)| CacheHit {
        status,
        matched_rule_ids: serde_json::from_value(ids).unwrap_or_default(),
    }))
}

/// Execute a retro-hunt on this node: snapshot the watermark, scan every
/// committed artifact at/below it not covered by the scan cache, commit
/// matches idempotently, and land in COMPLETED or COMPLETED_PARTIAL
/// (spec 15.1, 15.2). Synchronous for M0.
/// Enqueue a retro-hunt: validate, plan, pin watermark, leave state
/// `QUEUED`, and insert a `hunt_job` row. The server worker (or a sync
/// caller) runs [`execute_hunt`].
pub async fn enqueue_hunt(pool: &PgPool, tenant_id: Uuid, hunt_id: Uuid) -> Result<HuntResponse> {
    let hunt = get_hunt(pool, tenant_id, hunt_id).await?;
    if hunt.kind != "retro" {
        return Err(Error::BadRequest(
            "only retro hunts are run explicitly".into(),
        ));
    }
    if matches!(hunt.state.as_str(), "RUNNING" | "QUEUED") {
        return Err(Error::Conflict(format!("hunt {hunt_id} is {}", hunt.state)));
    }

    if let Some(msg) = crate::sandbox::check_min_tier(crate::sandbox::tier_from_env()) {
        return Err(Error::BadRequest(msg));
    }

    let bundle_id = compatible_hunt_bundle(pool, tenant_id, hunt_id).await?;
    set_state(pool, tenant_id, hunt_id, "VALIDATING").await?;
    let sources = registry::bundle_sources(pool, tenant_id, bundle_id).await?;
    if let Err(e) = scan::compile_bundle(&sources) {
        sqlx::query(
            "UPDATE hunt SET state = 'FAILED', error = $3, completed_at = $4
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(hunt_id)
        .bind(tenant_id)
        .bind(&e)
        .bind(Utc::now())
        .execute(pool)
        .await?;
        return Err(Error::RuleCompile(e));
    }

    let watermark = if let Some(w) = hunt.corpus_watermark {
        w
    } else {
        sqlx::query_scalar(
            "SELECT COALESCE(MAX(seq), 0) FROM artifact
             WHERE tenant_id = $1 AND storage_state = 'committed'",
        )
        .bind(tenant_id)
        .fetch_one(pool)
        .await?
    };
    let planned: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM artifact
         WHERE tenant_id = $1 AND storage_state = 'committed' AND scope = 'endpoint' AND seq <= $2",
    )
    .bind(tenant_id)
    .bind(watermark)
    .fetch_one(pool)
    .await?;
    sqlx::query(
        "UPDATE hunt SET state = 'PLANNED', corpus_watermark = $3, planned_artifacts = $4,
             scanned = 0, cache_hits = 0, matched = 0, timed_out = 0, failed = 0,
             error = NULL, completed_at = NULL
         WHERE id = $1 AND tenant_id = $2",
    )
    .bind(hunt_id)
    .bind(tenant_id)
    .bind(watermark)
    .bind(planned)
    .execute(pool)
    .await?;

    set_state(pool, tenant_id, hunt_id, "QUEUED").await?;
    sqlx::query(
        "INSERT INTO hunt_job (hunt_id, tenant_id, enqueued_at)
         VALUES ($1, $2, $3)
         ON CONFLICT (hunt_id) DO UPDATE
           SET enqueued_at = EXCLUDED.enqueued_at,
               claimed_at = NULL, claimed_by = NULL,
               finished_at = NULL, last_error = NULL",
    )
    .bind(hunt_id)
    .bind(tenant_id)
    .bind(Utc::now())
    .execute(pool)
    .await?;

    get_hunt(pool, tenant_id, hunt_id).await
}

/// Run a planned/queued hunt to completion (scan loop).
///
/// Once a watermark has been pinned, re-runs reuse it (cache-replay path)
/// and never expand the planned set to newer commits.
pub async fn execute_hunt(
    pool: &PgPool,
    cas: &FsCas,
    tenant_id: Uuid,
    hunt_id: Uuid,
) -> Result<HuntResponse> {
    let hunt = get_hunt(pool, tenant_id, hunt_id).await?;
    if hunt.kind != "retro" {
        return Err(Error::BadRequest(
            "only retro hunts are run explicitly".into(),
        ));
    }

    let bundle_id = compatible_hunt_bundle(pool, tenant_id, hunt_id).await?;
    let sources = registry::bundle_sources(pool, tenant_id, bundle_id).await?;
    let compiled = match scan::compile_bundle(&sources) {
        Ok(c) => c,
        Err(e) => {
            sqlx::query(
                "UPDATE hunt SET state = 'FAILED', error = $3, completed_at = $4
                 WHERE id = $1 AND tenant_id = $2",
            )
            .bind(hunt_id)
            .bind(tenant_id)
            .bind(&e)
            .bind(Utc::now())
            .execute(pool)
            .await?;
            return Err(Error::RuleCompile(e));
        }
    };

    let watermark = hunt.corpus_watermark.ok_or_else(|| {
        Error::BadRequest("hunt has no corpus_watermark; call enqueue/run first".into())
    })?;

    let tier = crate::sandbox::tier_from_env();
    if let Some(msg) = crate::sandbox::check_min_tier(tier) {
        sqlx::query(
            "UPDATE hunt SET state = 'FAILED', error = $3, completed_at = $4
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(hunt_id)
        .bind(tenant_id)
        .bind(&msg)
        .bind(Utc::now())
        .execute(pool)
        .await?;
        return Err(Error::BadRequest(msg));
    }

    sqlx::query(
        "UPDATE hunt SET state = 'RUNNING', started_at = COALESCE(started_at, $3)
         WHERE id = $1 AND tenant_id = $2",
    )
    .bind(hunt_id)
    .bind(tenant_id)
    .bind(Utc::now())
    .execute(pool)
    .await?;
    sqlx::query(
        "UPDATE hunt_job SET claimed_at = $2, claimed_by = 'local-worker'
         WHERE hunt_id = $1",
    )
    .bind(hunt_id)
    .bind(Utc::now())
    .execute(pool)
    .await
    .ok();

    let artifacts: Vec<(Uuid, Vec<u8>, String)> = sqlx::query_as(
        "SELECT id, sha256, object_key FROM artifact
         WHERE tenant_id = $1 AND storage_state = 'committed' AND scope = 'endpoint' AND seq <= $2
         ORDER BY seq",
    )
    .bind(tenant_id)
    .bind(watermark)
    .fetch_all(pool)
    .await?;

    let mut scanned = 0i64;
    let mut cache_hits = 0i64;
    let mut matched = 0i64;
    let mut timed_out = 0i64;
    let mut failed = 0i64;

    for (artifact_id, sha_raw, object_key) in &artifacts {
        let key = ScanCacheKey::new(tenant_id, sha_raw.clone(), &hunt.bundle_digest);

        if let Some(hit) = cache_lookup(pool, &key).await? {
            // Re-running the same immutable hunt never rereads bytes, but
            // cached TERMINAL states still count: a cached timeout/error
            // must keep the rerun COMPLETED_PARTIAL instead of silently
            // relabeling the hunt COMPLETED (spec 15.2, M9 review fix).
            cache_hits += 1;
            if hit.status == ScanStatus::Timeout.as_str() {
                timed_out += 1;
            } else if hit.status == ScanStatus::Error.as_str() {
                failed += 1;
            } else if hit.status == ScanStatus::Matched.as_str() {
                for rule_id in &hit.matched_rule_ids {
                    commit_match(
                        pool,
                        tenant_id,
                        hunt_id,
                        *artifact_id,
                        rule_id,
                        serde_json::json!({"cached": true}),
                    )
                    .await?;
                    matched += 1;
                    fire_hunt_match(pool, tenant_id, hunt_id, *artifact_id, rule_id).await?;
                }
            }
        } else {
            // M6: scans run in the sandboxed corpus-scanner subprocess by
            // default (tier from CORPUS_SCANNER_TIER; inprocess for dev).
            match cas.read(object_key) {
                Ok(bytes) => {
                    let sample_path = cas.root().join(object_key);
                    let scan = crate::sandbox::scan_with_tier(
                        tier,
                        &sources,
                        Some(&compiled),
                        &bytes,
                        Some(&sample_path),
                    )
                    .await;
                    match scan {
                        Ok(outcome) => {
                            let rule_ids: Vec<String> =
                                outcome.matches.iter().map(|m| m.rule_id.clone()).collect();
                            commit_cache_entry(
                                pool,
                                &key,
                                outcome.status.as_str(),
                                &rule_ids,
                                outcome.duration_ms,
                                outcome.error_code.as_deref(),
                            )
                            .await?;
                            match outcome.status {
                                ScanStatus::Matched => {
                                    scanned += 1;
                                    let rule_ids: Vec<String> =
                                        outcome.matches.iter().map(|m| m.rule_id.clone()).collect();
                                    let mitre = crate::detect::heuristic_mitre(&rule_ids);
                                    crate::detect::record(
                                        pool,
                                        tenant_id,
                                        *artifact_id,
                                        crate::detect::DetectionInput {
                                            source: "retro_hunt",
                                            severity: "high",
                                            title: &format!(
                                                "Retro-hunt match: {}",
                                                rule_ids.join(",")
                                            ),
                                            detail: serde_json::json!({
                                                "hunt_id": hunt_id,
                                                "bundle_digest": hunt.bundle_digest,
                                                "rules": rule_ids,
                                            }),
                                            mitre_techniques: &mitre,
                                        },
                                    )
                                    .await
                                    .ok();
                                    for m in &outcome.matches {
                                        let summary = serde_json::to_value(m).unwrap_or_default();
                                        commit_match(
                                            pool,
                                            tenant_id,
                                            hunt_id,
                                            *artifact_id,
                                            &m.rule_id,
                                            summary,
                                        )
                                        .await?;
                                        matched += 1;
                                        fire_hunt_match(
                                            pool,
                                            tenant_id,
                                            hunt_id,
                                            *artifact_id,
                                            &m.rule_id,
                                        )
                                        .await?;
                                    }
                                }
                                ScanStatus::Clean => scanned += 1,
                                ScanStatus::Timeout => timed_out += 1,
                                ScanStatus::Error => failed += 1,
                            }
                        }
                        Err(e) => {
                            if e.kind() == std::io::ErrorKind::TimedOut {
                                timed_out += 1;
                            } else {
                                failed += 1;
                            }
                            tracing::warn!(error = %e, %hunt_id, %artifact_id, "scan helper did not return a usable result");
                        }
                    }
                }
                Err(e) => {
                    failed += 1;
                    commit_cache_entry(pool, &key, "error", &[], 0, Some(&e.to_string())).await?;
                }
            }
        }

        sqlx::query(
            "UPDATE hunt SET scanned = $3, cache_hits = $4, matched = $5, timed_out = $6, failed = $7
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(hunt_id)
        .bind(tenant_id)
        .bind(scanned)
        .bind(cache_hits)
        .bind(matched)
        .bind(timed_out)
        .bind(failed)
        .execute(pool)
        .await?;
    }

    // COMPLETED_PARTIAL is mandatory when anything timed out or failed (spec 15.2).
    let final_state = if timed_out > 0 || failed > 0 {
        "COMPLETED_PARTIAL"
    } else {
        "COMPLETED"
    };
    sqlx::query("UPDATE hunt SET state = $3, completed_at = $4 WHERE id = $1 AND tenant_id = $2")
        .bind(hunt_id)
        .bind(tenant_id)
        .bind(final_state)
        .bind(Utc::now())
        .execute(pool)
        .await?;
    sqlx::query("UPDATE hunt_job SET finished_at = $2 WHERE hunt_id = $1")
        .bind(hunt_id)
        .bind(Utc::now())
        .execute(pool)
        .await
        .ok();

    get_hunt(pool, tenant_id, hunt_id).await
}

/// Convenience: enqueue then execute in the same task (sync path for tests
/// and `?sync=1`).
pub async fn run_hunt(
    pool: &PgPool,
    cas: &FsCas,
    tenant_id: Uuid,
    hunt_id: Uuid,
) -> Result<HuntResponse> {
    enqueue_hunt(pool, tenant_id, hunt_id).await?;
    execute_hunt(pool, cas, tenant_id, hunt_id).await
}

/// Claim the next queued hunt job for this worker's engine. Returns `(tenant_id, hunt_id)`.
/// Uses a transaction so SKIP LOCKED is safe under concurrent workers.
pub async fn claim_next_job(pool: &PgPool, worker_id: &str) -> Result<Option<(Uuid, Uuid)>> {
    let mut tx = pool.begin().await?;
    let row: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT j.tenant_id, j.hunt_id FROM hunt_job j
         JOIN hunt h ON h.id = j.hunt_id AND h.tenant_id = j.tenant_id
         JOIN rule_bundle b ON b.id = h.bundle_id AND b.tenant_id = h.tenant_id
         WHERE j.finished_at IS NULL AND j.claimed_at IS NULL AND b.engine_version = $1
         ORDER BY j.enqueued_at
         FOR UPDATE OF j SKIP LOCKED
         LIMIT 1",
    )
    .bind(crate::ENGINE_VERSION)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((tenant_id, hunt_id)) = row else {
        tx.rollback().await?;
        return Ok(None);
    };
    sqlx::query("UPDATE hunt_job SET claimed_at = now(), claimed_by = $2 WHERE hunt_id = $1")
        .bind(hunt_id)
        .bind(worker_id)
        .execute(&mut *tx)
        .await?;
    // Mark hunt RUNNING only if still QUEUED (idempotent claim).
    let updated = sqlx::query(
        "UPDATE hunt SET state = 'RUNNING', started_at = COALESCE(started_at, now())
         WHERE id = $1 AND tenant_id = $2 AND state = 'QUEUED'",
    )
    .bind(hunt_id)
    .bind(tenant_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    if updated == 0 {
        // Another worker already advanced state; still return for execute
        // which is safe to re-enter only if not terminal — execute_hunt
        // will re-read state.
    }
    Ok(Some((tenant_id, hunt_id)))
}

/// Forward coverage (spec 15.9): scan newly committed bytes with every
/// active bundle, filling the same scan cache and match tables. Returns the
/// rule ids that matched across all active bundles.
pub async fn forward_scan(
    pool: &PgPool,
    tenant_id: Uuid,
    artifact_id: Uuid,
    sha_raw: &[u8],
    bytes: &[u8],
    object_key: &str,
    cas: &FsCas,
) -> Result<Vec<String>> {
    let bundles: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT id, digest, engine_version FROM rule_bundle WHERE tenant_id = $1 AND active",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;

    let tier = crate::sandbox::tier_from_env();
    let sample_path = cas.root().join(object_key);
    let mut all_matches = Vec::new();
    for (bundle_id, digest, engine_version) in bundles {
        if let Err(error) = require_bundle_engine(&engine_version) {
            tracing::warn!(%tenant_id, %bundle_id, %error, "skipped forward scan for incompatible rule bundle");
            continue;
        }
        let key = ScanCacheKey::new(tenant_id, sha_raw.to_vec(), &digest);
        if cache_lookup(pool, &key).await?.is_some() {
            continue;
        }
        let sources = registry::bundle_sources(pool, tenant_id, bundle_id).await?;
        let compiled = scan::compile_bundle(&sources).map_err(Error::RuleCompile)?;
        let scan = crate::sandbox::scan_with_tier(
            tier,
            &sources,
            Some(&compiled),
            bytes,
            Some(&sample_path),
        )
        .await;
        let (status, matches) = match scan {
            Ok(outcome) => {
                let rule_ids: Vec<String> =
                    outcome.matches.iter().map(|m| m.rule_id.clone()).collect();
                commit_cache_entry(
                    pool,
                    &key,
                    outcome.status.as_str(),
                    &rule_ids,
                    outcome.duration_ms,
                    outcome.error_code.as_deref(),
                )
                .await?;
                (outcome.status, outcome.matches)
            }
            Err(e) => {
                tracing::warn!(error = %e, %bundle_id, %artifact_id, "forward scan helper did not return a usable result");
                let status = if e.kind() == std::io::ErrorKind::TimedOut {
                    ScanStatus::Timeout
                } else {
                    ScanStatus::Error
                };
                (status, Vec::new())
            }
        };
        let rule_ids: Vec<String> = matches.iter().map(|m| m.rule_id.clone()).collect();

        if let Some((forward_hunt_id,)) = sqlx::query_as::<_, (Uuid,)>(
            "SELECT id FROM hunt WHERE tenant_id = $1 AND bundle_id = $2 AND kind = 'forward'",
        )
        .bind(tenant_id)
        .bind(bundle_id)
        .fetch_optional(pool)
        .await?
        {
            for m in &matches {
                let summary = serde_json::to_value(m).unwrap_or_default();
                commit_match(
                    pool,
                    tenant_id,
                    forward_hunt_id,
                    artifact_id,
                    &m.rule_id,
                    summary,
                )
                .await?;
            }
            // Count every terminal scan (clean, match, timeout, error) so the
            // forward hunt reflects post-commit coverage, not only hits.
            let (d_scanned, d_matched, d_timeout, d_failed) = match status {
                ScanStatus::Clean | ScanStatus::Matched => (1i64, matches.len() as i64, 0i64, 0i64),
                ScanStatus::Timeout => (0, 0, 1, 0),
                ScanStatus::Error => (0, 0, 0, 1),
            };
            sqlx::query(
                "UPDATE hunt SET scanned = scanned + $2, matched = matched + $3,
                     timed_out = timed_out + $4, failed = failed + $5
                 WHERE id = $1 AND tenant_id = $6",
            )
            .bind(forward_hunt_id)
            .bind(d_scanned)
            .bind(d_matched)
            .bind(d_timeout)
            .bind(d_failed)
            .bind(tenant_id)
            .execute(pool)
            .await?;
        }
        if !rule_ids.is_empty() {
            let mitre = crate::detect::heuristic_mitre(&rule_ids);
            crate::detect::record(
                pool,
                tenant_id,
                artifact_id,
                crate::detect::DetectionInput {
                    source: "forward_scan",
                    severity: "medium",
                    title: &format!("Forward coverage match: {}", rule_ids.join(",")),
                    detail: serde_json::json!({
                        "bundle_digest": digest,
                        "rules": rule_ids,
                    }),
                    mitre_techniques: &mitre,
                },
            )
            .await
            .ok();
            for m in &matches {
                if let Some((forward_hunt_id,)) = sqlx::query_as::<_, (Uuid,)>(
                    "SELECT id FROM hunt WHERE tenant_id = $1 AND bundle_id = $2 AND kind = 'forward'",
                )
                .bind(tenant_id)
                .bind(bundle_id)
                .fetch_optional(pool)
                .await?
                {
                    fire_hunt_match(pool, tenant_id, forward_hunt_id, artifact_id, &m.rule_id)
                        .await
                        .ok();
                }
            }
            all_matches.extend(rule_ids);
        }
    }
    Ok(all_matches)
}

/// Trigger event for a committed hunt match (fires are idempotent-tolerant;
/// the outbox is at-least-once by design).
async fn fire_hunt_match(
    pool: &PgPool,
    tenant_id: Uuid,
    hunt_id: Uuid,
    artifact_id: Uuid,
    rule_id: &str,
) -> Result<()> {
    crate::triggers::fire(
        pool,
        tenant_id,
        crate::triggers::CONDITION_HUNT_MATCH,
        serde_json::json!({
            "type": "hunt_match",
            "hunt_id": hunt_id,
            "artifact_id": artifact_id,
            "rule_id": rule_id,
        }),
    )
    .await?;
    Ok(())
}
