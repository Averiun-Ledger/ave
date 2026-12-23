#[cfg(feature = "test")]
use std::env;
use std::time::Duration;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
};

use ave_common::{
    ValueWrapper,
    identity::{DigestIdentifier, HashAlgorithm, hash_borsh},
};
use ave_contract_sdk::runtime::{
    CompiledModule, ContractRuntime, RuntimeError,
};
use base64::{Engine as Base64Engine, prelude::BASE64_STANDARD};
#[cfg(feature = "test")]
use borsh::to_vec;
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
#[cfg(feature = "test")]
use serde_json::Value;
use thiserror::Error;
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tracing::debug;

use super::error::CompilerError;
use ave_build;

/// Maximum time allowed for a single contract build: the shared
/// `ave-build` default, so node and off-chain tooling give up on a
/// hung build at the same point.
pub(crate) const BUILD_TIMEOUT: Duration =
    Duration::from_secs(ave_build::BUILD_TIMEOUT_SECS);

#[cfg(any(feature = "compiler-service", feature = "toolchain"))]
pub(crate) const BUILD_TARGET_DIR: &str = ".build-target";
#[cfg(any(feature = "compiler-service", feature = "toolchain"))]
pub(crate) const SHARED_CARGO_HOME_DIR: &str = ".cargo-home";
#[cfg(any(feature = "compiler-service", feature = "toolchain"))]
pub(crate) const VENDOR_DIR: &str = "vendor";
const ARTIFACT_PRECOMPILED: &str = "contract.cwasm";
const LEGACY_ARTIFACT_METADATA: &str = "contract.json";
#[cfg(feature = "test")]
const GLOBAL_CACHE_DIR: &str = "ave-contract-artifacts";
#[cfg(feature = "test")]
const GLOBAL_CACHE_METADATA: &str = "metadata.borsh";

#[derive(
    Debug, Clone, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub struct ContractArtifactRecord {
    pub contract_hash: DigestIdentifier,
    pub manifest_hash: DigestIdentifier,
    pub wasm_hash: DigestIdentifier,
    pub cwasm_hash: DigestIdentifier,
    pub engine_fingerprint: DigestIdentifier,
    pub toolchain_fingerprint: DigestIdentifier,
}

pub fn compilation_toml() -> String {
    ave_contract_sdk::runtime::CONTRACT_CARGO_TOML.to_owned()
}

/// Absolute vendor directory for a build (`<contracts_root>/vendor`),
/// for the cargo config above. Absolute so the `{vendor}` remap
/// matches exactly the prefix cargo records — relative would resolve
/// against the build dir at compile time and bake the random staging
/// suffix into artifacts. `None` when the vendor dir is absent or
/// the build dir escapes the root: then no vendor section is
/// emitted, same as before.
#[cfg(any(feature = "compiler-service", feature = "toolchain"))]
pub(crate) fn vendor_dir_for_build(
    build_dir: &Path,
    contracts_root: &Path,
) -> Option<PathBuf> {
    if !contracts_root.join(VENDOR_DIR).exists() {
        return None;
    }
    ave_common::build::absolute_vendor_dir(build_dir, contracts_root)
}

/// Maps a shared build failure to the node taxonomy. Infrastructure
/// problems stay local-fatal here (disk, toolchain probe); the
/// caller decides verdicts. A failed build also carries its stderr
/// tail for the log — the vote itself carries no details.
#[cfg(any(feature = "compiler-service", feature = "toolchain"))]
pub(crate) fn map_build_error(error: ave_build::BuildError) -> CompilerError {
    use ave_build::BuildError as E;
    match error {
        E::DirectoryCreationFailed { path, details } => {
            CompilerError::DirectoryCreationFailed { path, details }
        }
        E::FileWriteFailed { path, details } => {
            CompilerError::FileWriteFailed { path, details }
        }
        E::FileReadFailed {
            path,
            details,
            kind,
        } => CompilerError::FileReadFailed {
            path,
            kind,
            details,
        },
        E::CargoSpawnFailed { details } => {
            CompilerError::CargoBuildFailed { details }
        }
        E::CompilationFailed { stderr } => {
            let tail = stderr
                .trim()
                .chars()
                .rev()
                .take(2048)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>();
            tracing::warn!(
                stderr = %tail,
                "Contract build failed"
            );
            CompilerError::CompilationFailed
        }
        E::BuildTimeout { secs } => CompilerError::BuildTimeout { secs },
        E::ToolchainProbeFailed { details } => {
            CompilerError::ToolchainFingerprintFailed { details }
        }
        E::SerializationError { context, details } => {
            CompilerError::SerializationError {
                context: context.to_owned(),
                details,
            }
        }
    }
}

/// Decode-stage failures: the caller's bytes never reach a build.
#[derive(Debug, Error, Clone)]
pub enum ContractSourceError {
    #[error("base64 decode failed: {details}")]
    Base64DecodeFailed { details: String },
    #[error("contract source decompression failed: {details}")]
    SourceDecompressionFailed { details: String },
    #[error("contract source too large: {size} bytes (max {max})")]
    ContractSourceTooLarge { size: usize, max: usize },
    #[error("serialization error [{context}]: {details}")]
    SerializationError { context: String, details: String },
}

/// Maximum accepted contract source size, like the node enforces.
pub const MAX_CONTRACT_SOURCE_BYTES: usize = 1024 * 1024;

/// zstd frame magic number (little-endian 0xFD2FB528).
///
/// A base64-decoded contract payload starting with these bytes is
/// a compressed source; anything else is a plain UTF-8 source — a
/// Rust source can never begin with this non-UTF-8 prefix, so the
/// formats are unambiguous and both stay accepted (plain payloads
/// in already-committed events keep replaying).
pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Decodes a governance-event contract payload into source bytes.
///
/// Base64, then bounded zstd decompression when the decoded payload
/// carries the
/// zstd magic number. Deterministic and identical on every node.
pub fn decode_contract_source(
    contract: &str,
) -> Result<Vec<u8>, ContractSourceError> {
    let decoded = BASE64_STANDARD.decode(contract).map_err(|e| {
        ContractSourceError::Base64DecodeFailed {
            details: e.to_string(),
        }
    })?;
    if decoded.starts_with(&ZSTD_MAGIC) {
        return zstd::bulk::decompress(&decoded, MAX_CONTRACT_SOURCE_BYTES)
            .map_err(|e| ContractSourceError::SourceDecompressionFailed {
                details: e.to_string(),
            });
    }
    if decoded.len() > MAX_CONTRACT_SOURCE_BYTES {
        return Err(ContractSourceError::ContractSourceTooLarge {
            size: decoded.len(),
            max: MAX_CONTRACT_SOURCE_BYTES,
        });
    }
    Ok(decoded)
}

/// Validates that `contract` is a well-formed contract payload: base64
/// carrying a plain or zstd-compressed source within
/// [`MAX_CONTRACT_SOURCE_BYTES`].
///
/// The node runs this cheap local check before delegating a build to the
/// compiler: a malformed payload is a request error
/// ([`ContractSourceError::Base64DecodeFailed`] and friends), not a build
/// error, and must not be conflated with "the contract does not compile".
pub fn validate_contract_source(
    contract: &str,
) -> Result<(), ContractSourceError> {
    decode_contract_source(contract).map(|_| ())
}

pub fn hash_bytes(
    hash: HashAlgorithm,
    bytes: &[u8],
    context: &'static str,
) -> Result<DigestIdentifier, ContractSourceError> {
    // Slices serialize exactly like `Vec` in Borsh (length prefix plus raw
    // bytes), so hashing the slice directly keeps every digest identical
    // while sparing a multi-megabyte clone on hot paths.
    hash_borsh(&*hash.hasher(), &bytes).map_err(|e| {
        ContractSourceError::SerializationError {
            context: context.to_owned(),
            details: e.to_string(),
        }
    })
}

#[cfg(feature = "test")]
fn artifact_wasm_path_in(base_path: &Path) -> PathBuf {
    base_path.join(ave_build::ARTIFACT_WASM)
}

fn artifact_wasm_path(contract_path: &Path) -> PathBuf {
    contract_path.join(ave_build::ARTIFACT_WASM)
}

#[cfg(feature = "test")]
fn artifact_precompiled_path_in(base_path: &Path) -> PathBuf {
    base_path.join(ARTIFACT_PRECOMPILED)
}

fn artifact_precompiled_path(contract_path: &Path) -> PathBuf {
    contract_path.join(ARTIFACT_PRECOMPILED)
}

fn legacy_artifact_metadata_path(contract_path: &Path) -> PathBuf {
    contract_path.join(LEGACY_ARTIFACT_METADATA)
}

#[cfg(feature = "test")]
fn global_cache_root(scope: &str) -> PathBuf {
    // Namespaced per test process AND per node contracts dir: the cache
    // key embeds each ScriptedCompiler instance's fingerprint, whose
    // counter restarts in every process — a shared dir lets one run
    // serve another run's transformed bytes (or starve its pool
    // assertions, as REC-01 learned). Within a process the scope keeps
    // nodes from serving each other's bytes: a node that never built
    // must miss (dead pool stays dead), exactly like production, where
    // every node owns its disk state. First build still serves the
    // whole run through the compiler pool store.
    env::temp_dir().join(format!(
        "{}-{}-{}",
        GLOBAL_CACHE_DIR,
        std::process::id(),
        scope
    ))
}

/// Scope string isolating one node's share of the global test cache:
/// stable for the node's lifetime (restarts reuse their dirs), distinct
/// across nodes.
#[cfg(feature = "test")]
pub fn global_cache_scope(contracts_path: &Path) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    contracts_path.to_string_lossy().hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

#[cfg(feature = "test")]
pub fn global_cache_entry_dir(
    scope: &str,
    contract_hash: &DigestIdentifier,
    manifest_hash: &DigestIdentifier,
    engine_fingerprint: &DigestIdentifier,
    toolchain_fingerprint: &DigestIdentifier,
) -> PathBuf {
    global_cache_root(scope).join(format!(
        "{contract_hash}_{manifest_hash}_{engine_fingerprint}_{toolchain_fingerprint}"
    ))
}

#[cfg(feature = "test")]
fn global_cache_metadata_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(GLOBAL_CACHE_METADATA)
}

/// Unique suffix per atomic write: two writers can persist the same
/// artifact concurrently (two compile children building the same source
/// into the same staging directory). A fixed `.tmp` sibling makes one
/// writer's rename steal the other's temp file, and the loser's ENOENT
/// is a spurious local-fatal write error that crashes the node. The
/// content is identical either way — same source, same toolchain — so
/// the last rename simply wins.
static ATOMIC_WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomic file write: write to a temp sibling, fsync it, rename over
/// the target and fsync the directory. A crash or power cut leaves
/// either the old bytes or the new ones, never a truncated file.
///
/// Resilient to a concurrent directory removal: abort sweeps delete
/// staging directories while another task of the same node may still
/// be writing into them. On `NotFound` the directory is recreated and
/// the write retried exactly once. Deleters here are single-shot (one
/// abort sweep, one promotion rename, one boot sweep), so the retry
/// can not meet the same deleter twice; a second failure is a genuine
/// disk problem and surfaces exactly as before.
async fn write_file_atomic(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<(), CompilerError> {
    let target = dir.join(file_name);
    let result = attempt_atomic_write(dir, &target, file_name, bytes).await;
    let result = if matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        // Best-effort resurrection: a concurrent sweep removed the
        // directory after our caller created it. A leftover stage (if
        // the deleter already finished) follows the documented
        // leftover policy (boot sweep / next commit touching it).
        let _ = fs::create_dir_all(dir).await;
        attempt_atomic_write(dir, &target, file_name, bytes).await
    } else {
        result
    };
    result.map_err(|e| CompilerError::FileWriteFailed {
        path: target.to_string_lossy().to_string(),
        details: e.to_string(),
    })
}

/// Single attempt of the atomic write with a fresh temp sibling name.
async fn attempt_atomic_write(
    dir: &Path,
    target: &Path,
    file_name: &str,
    bytes: &[u8],
) -> std::io::Result<()> {
    let tmp = dir.join(format!(
        "{file_name}.tmp.{}.{}",
        std::process::id(),
        ATOMIC_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = async {
        let mut file = fs::File::create(&tmp).await?;
        file.write_all(bytes).await?;
        file.sync_all().await?;
        drop(file);
        fs::rename(&tmp, target).await?;
        fs::File::open(dir).await?.sync_all().await?;
        Ok::<(), std::io::Error>(())
    }
    .await;
    if result.is_err() {
        let _ = fs::remove_file(&tmp).await;
    }
    result
}

pub async fn load_artifact_wasm(
    contract_path: &Path,
) -> Result<Vec<u8>, CompilerError> {
    let wasm_path = artifact_wasm_path(contract_path);
    fs::read(&wasm_path)
        .await
        .map_err(|e| CompilerError::file_read(wasm_path.to_string_lossy(), e))
}

#[cfg(feature = "test")]
async fn load_artifact_wasm_from(
    base_path: &Path,
) -> Result<Vec<u8>, CompilerError> {
    let wasm_path = artifact_wasm_path_in(base_path);
    fs::read(&wasm_path)
        .await
        .map_err(|e| CompilerError::file_read(wasm_path.to_string_lossy(), e))
}

pub async fn load_artifact_precompiled(
    contract_path: &Path,
) -> Result<Vec<u8>, CompilerError> {
    let precompiled_path = artifact_precompiled_path(contract_path);
    fs::read(&precompiled_path).await.map_err(|e| {
        CompilerError::file_read(precompiled_path.to_string_lossy(), e)
    })
}

#[cfg(feature = "test")]
async fn load_artifact_precompiled_from(
    base_path: &Path,
) -> Result<Vec<u8>, CompilerError> {
    let precompiled_path = artifact_precompiled_path_in(base_path);
    fs::read(&precompiled_path).await.map_err(|e| {
        CompilerError::file_read(precompiled_path.to_string_lossy(), e)
    })
}

pub async fn persist_artifact(
    contract_path: &Path,
    wasm_bytes: &[u8],
    precompiled_bytes: &[u8],
) -> Result<(), CompilerError> {
    fs::create_dir_all(contract_path).await.map_err(|e| {
        CompilerError::DirectoryCreationFailed {
            path: contract_path.to_string_lossy().to_string(),
            details: e.to_string(),
        }
    })?;
    // A new directory entry lives in its parent: fsync the parent so a
    // crash can not lose the whole entry (only a recompile, never
    // corruption — but avoid even that). Best-effort: persistence of
    // the files themselves is already fsynced below.
    if let Some(parent) = contract_path.parent()
        && let Ok(dir) = fs::File::open(parent).await
        && let Err(e) = dir.sync_all().await
    {
        debug!(
            error = %e,
            path = %parent.display(),
            "Failed to fsync artifact parent directory"
        );
    }

    // wasm first, precompiled second: the precompiled file marks a
    // complete artifact (readers require it before trusting the wasm).
    write_file_atomic(contract_path, ave_build::ARTIFACT_WASM, wasm_bytes)
        .await?;
    write_file_atomic(contract_path, ARTIFACT_PRECOMPILED, precompiled_bytes)
        .await?;

    let legacy_metadata_path = legacy_artifact_metadata_path(contract_path);
    let _ = fs::remove_file(&legacy_metadata_path).await;

    Ok(())
}

#[cfg(feature = "test")]
pub async fn persist_global_cache_artifact(
    cache_dir: &Path,
    metadata: &ContractArtifactRecord,
    wasm_bytes: &[u8],
    precompiled_bytes: &[u8],
) -> Result<(), CompilerError> {
    fs::create_dir_all(cache_dir).await.map_err(|e| {
        CompilerError::DirectoryCreationFailed {
            path: cache_dir.to_string_lossy().to_string(),
            details: e.to_string(),
        }
    })?;

    let artifact_path = artifact_wasm_path_in(cache_dir);
    fs::write(&artifact_path, wasm_bytes).await.map_err(|e| {
        CompilerError::FileWriteFailed {
            path: artifact_path.to_string_lossy().to_string(),
            details: e.to_string(),
        }
    })?;

    let precompiled_path = artifact_precompiled_path_in(cache_dir);
    fs::write(&precompiled_path, precompiled_bytes)
        .await
        .map_err(|e| CompilerError::FileWriteFailed {
            path: precompiled_path.to_string_lossy().to_string(),
            details: e.to_string(),
        })?;

    let metadata_path = global_cache_metadata_path(cache_dir);
    fs::write(
        &metadata_path,
        to_vec(metadata).map_err(|e| CompilerError::SerializationError {
            context: "global cache metadata".to_owned(),
            details: e.to_string(),
        })?,
    )
    .await
    .map_err(|e| CompilerError::FileWriteFailed {
        path: metadata_path.to_string_lossy().to_string(),
        details: e.to_string(),
    })?;

    Ok(())
}

#[cfg(feature = "test")]
async fn load_global_cache_metadata(
    cache_dir: &Path,
) -> Result<ContractArtifactRecord, CompilerError> {
    let metadata_path = global_cache_metadata_path(cache_dir);
    let metadata_bytes = fs::read(&metadata_path).await.map_err(|e| {
        CompilerError::file_read(metadata_path.to_string_lossy(), e)
    })?;

    ContractArtifactRecord::try_from_slice(&metadata_bytes).map_err(|e| {
        CompilerError::SerializationError {
            context: "global cache metadata".to_owned(),
            details: e.to_string(),
        }
    })
}

pub fn precompile_module(
    contract_runtime: &ContractRuntime,
    wasm_bytes: &[u8],
) -> Result<(Vec<u8>, Arc<CompiledModule>), CompilerError> {
    let (module, precompiled_bytes) = contract_runtime
        .compile(wasm_bytes)
        .map_err(map_runtime_error_to_compiler_error)?;

    Ok((precompiled_bytes, Arc::new(module)))
}

pub fn validate_module(
    contract_runtime: &ContractRuntime,
    module: &CompiledModule,
    state: ValueWrapper,
) -> Result<(), CompilerError> {
    contract_runtime
        .validate_with_deadline(module, &state, BUILD_TIMEOUT)
        .map_err(map_runtime_error_to_compiler_error)
}

pub fn build_contract_record(
    hash: HashAlgorithm,
    contract_hash: DigestIdentifier,
    manifest_hash: DigestIdentifier,
    wasm_bytes: &[u8],
    precompiled_bytes: &[u8],
    engine_fingerprint: DigestIdentifier,
    toolchain_fingerprint: DigestIdentifier,
) -> Result<ContractArtifactRecord, CompilerError> {
    let wasm_hash = hash_bytes(hash, wasm_bytes, "wasm artifact")?;
    let cwasm_hash = hash_bytes(hash, precompiled_bytes, "cwasm artifact")?;

    Ok(ContractArtifactRecord {
        contract_hash,
        manifest_hash,
        wasm_hash,
        cwasm_hash,
        engine_fingerprint,
        toolchain_fingerprint,
    })
}

pub fn metadata_matches(
    persisted: &ContractArtifactRecord,
    expected_contract_hash: &DigestIdentifier,
    expected_manifest_hash: &DigestIdentifier,
    expected_engine_fingerprint: &DigestIdentifier,
    expected_toolchain_fingerprint: &DigestIdentifier,
) -> bool {
    persisted.contract_hash == *expected_contract_hash
        && persisted.manifest_hash == *expected_manifest_hash
        && persisted.engine_fingerprint == *expected_engine_fingerprint
        && persisted.toolchain_fingerprint == *expected_toolchain_fingerprint
}

#[cfg(feature = "test")]
pub async fn try_load_global_cache(
    hash: HashAlgorithm,
    contract_runtime: &Arc<ContractRuntime>,
    initial_value: Value,
    scope: &str,
    contract_hash: &DigestIdentifier,
    manifest_hash: &DigestIdentifier,
    engine_fingerprint: &DigestIdentifier,
    toolchain_fingerprint: &DigestIdentifier,
) -> Result<
    Option<(
        Arc<CompiledModule>,
        ContractArtifactRecord,
        &'static str,
        Vec<u8>,
        Vec<u8>,
    )>,
    CompilerError,
> {
    let cache_dir = global_cache_entry_dir(
        scope,
        contract_hash,
        manifest_hash,
        engine_fingerprint,
        toolchain_fingerprint,
    );

    let persisted = match load_global_cache_metadata(&cache_dir).await {
        Ok(metadata) => metadata,
        Err(error) => {
            debug!(
                error = %error,
                path = %cache_dir.display(),
                "Global contract cache metadata unavailable"
            );
            return Ok(None);
        }
    };

    if !metadata_matches(
        &persisted,
        contract_hash,
        manifest_hash,
        engine_fingerprint,
        toolchain_fingerprint,
    ) {
        return Ok(None);
    }

    let wasm_bytes = match load_artifact_wasm_from(&cache_dir).await {
        Ok(bytes) => bytes,
        Err(error) => {
            debug!(
                error = %error,
                path = %cache_dir.display(),
                "Global contract cache wasm artifact unavailable"
            );
            return Ok(None);
        }
    };

    let wasm_hash =
        hash_bytes(hash, &wasm_bytes, "global cache wasm artifact")?;
    if wasm_hash != persisted.wasm_hash {
        debug!(
            expected = %persisted.wasm_hash,
            actual = %wasm_hash,
            path = %cache_dir.display(),
            "Global cache wasm artifact hash mismatch"
        );
        return Ok(None);
    }

    if let Ok(precompiled_bytes) =
        load_artifact_precompiled_from(&cache_dir).await
    {
        let precompiled_hash = hash_bytes(
            hash,
            &precompiled_bytes,
            "global cache cwasm artifact",
        )?;
        if precompiled_hash == persisted.cwasm_hash
            && let Ok((_, module)) =
                precompile_module(contract_runtime, &wasm_bytes)
            && validate_module(
                contract_runtime,
                &module,
                ValueWrapper(initial_value.clone()),
            )
            .is_ok()
        {
            return Ok(Some((
                module,
                persisted,
                "global_cwasm_hit",
                wasm_bytes,
                precompiled_bytes,
            )));
        }
    }

    if let Ok((precompiled_bytes, module)) =
        precompile_module(contract_runtime, &wasm_bytes)
        && validate_module(
            contract_runtime,
            &module,
            ValueWrapper(initial_value),
        )
        .is_ok()
    {
        let refreshed_record = build_contract_record(
            hash,
            contract_hash.clone(),
            manifest_hash.clone(),
            &wasm_bytes,
            &precompiled_bytes,
            engine_fingerprint.clone(),
            toolchain_fingerprint.clone(),
        )?;

        if let Err(error) = persist_global_cache_artifact(
            &cache_dir,
            &refreshed_record,
            &wasm_bytes,
            &precompiled_bytes,
        )
        .await
        {
            debug!(
                error = %error,
                path = %cache_dir.display(),
                "Failed to refresh global contract cache artifact"
            );
        }

        return Ok(Some((
            module,
            refreshed_record,
            "global_wasm_hit",
            wasm_bytes,
            precompiled_bytes,
        )));
    }

    Ok(None)
}

pub fn map_runtime_error_to_compiler_error(
    error: RuntimeError,
) -> CompilerError {
    match error {
        // The wasmtime engine cannot be built: the host is broken, not the
        // contract — must never be reported as a contract failure.
        RuntimeError::EngineCreation(details) => {
            CompilerError::EngineCreation { details }
        }
        RuntimeError::PrecompileFailed(details) => {
            CompilerError::WasmPrecompileFailed { details }
        }
        RuntimeError::DeserializationFailed(details) => {
            CompilerError::WasmDeserializationFailed { details }
        }
        RuntimeError::InvalidModule(kind) => {
            CompilerError::InvalidModule { kind }
        }
        RuntimeError::EntryPointNotFound { function } => {
            CompilerError::EntryPointNotFound { function }
        }
        RuntimeError::ContractExecutionFailed(details) => {
            CompilerError::ContractExecutionFailed { details }
        }
        // Deterministic (same fuel budget on every node): a contract
        // failure, never a broken-node signal.
        RuntimeError::OutOfFuel { stats } => CompilerError::FuelLimitError {
            details: format!(
                "contract ran out of fuel after consuming {} units",
                stats.fuel_consumed
            ),
        },
        // A local ceiling may be larger on another compiler: report
        // unavailable compilers instead of a verdict against the contract.
        RuntimeError::ResourceLimit { resource, details } => {
            CompilerError::CompilersUnavailable {
                details: format!("{resource} limit: {details}"),
            }
        }
        RuntimeError::InvalidLimits(details) => {
            CompilerError::CompilersUnavailable { details }
        }
        RuntimeError::FuelLimitError(details) => {
            CompilerError::FuelLimitError { details }
        }
        // Build-time validation has a wall-clock deadline now. A local
        // timeout means this compiler could not finish the build:
        // report unavailable compilers (retry elsewhere), never a
        // verdict against the contract.
        RuntimeError::DeadlineExceeded => CompilerError::CompilersUnavailable {
            details: "contract exceeded wall-clock deadline during validation"
                .to_owned(),
        },
        RuntimeError::InstantiationFailed(details) => {
            CompilerError::InstantiationFailed { details }
        }
        RuntimeError::MemoryAllocationFailed(details) => {
            CompilerError::MemoryAllocationFailed { details }
        }
        // These contexts deserialize bytes produced by the contract (its
        // result buffers and final state): garbage there is a deterministic
        // contract failure, not a host serialization problem.
        RuntimeError::SerializationError { context, details }
            if matches!(
                context.as_str(),
                "execution result" | "final state json" | "init check result"
            ) =>
        {
            CompilerError::ContractExecutionFailed {
                details: format!(
                    "invalid contract output [{context}]: {details}"
                ),
            }
        }
        RuntimeError::SerializationError { context, details } => {
            CompilerError::SerializationError { context, details }
        }
    }
}

#[cfg(all(test, feature = "test"))]
mod tests {
    use super::*;
    use ave_common::identity::hash_borsh;
    use base64::{Engine as Base64Engine, prelude::BASE64_STANDARD};

    /// Distinct fingerprints per case so parallel tests never share a
    /// global cache entry.
    fn test_fingerprints(
        tag: &str,
    ) -> (
        DigestIdentifier,
        DigestIdentifier,
        DigestIdentifier,
        DigestIdentifier,
    ) {
        let hash = HashAlgorithm::Blake3;
        let digest = |label: &str| {
            hash_borsh(
                &*hash.hasher(),
                &format!("global-cache-test-{tag}-{label}"),
            )
            .expect("hashing a static label must succeed")
        };
        (
            digest("contract"),
            digest("manifest"),
            digest("engine"),
            digest("toolchain"),
        )
    }

    /// Corrupt or missing global cache entries must be a clean miss
    /// (`None` → fall through to the compiler pool), never a bad module:
    /// a poisoned shared cache would silently corrupt the whole suite.
    #[tokio::test]
    async fn global_cache_integrity_guards() {
        let runtime = Arc::new(
            ContractRuntime::new(None).expect("runtime must be created"),
        );

        // Case 1: corrupt metadata.borsh (invalid borsh) → miss.
        let (contract, manifest, engine, toolchain) = test_fingerprints("meta");
        let cache_dir = global_cache_entry_dir(
            "unittest", &contract, &manifest, &engine, &toolchain,
        );
        fs::create_dir_all(&cache_dir)
            .await
            .expect("cache dir must be created");
        fs::write(global_cache_metadata_path(&cache_dir), b"not borsh")
            .await
            .expect("metadata must be written");
        let result = try_load_global_cache(
            HashAlgorithm::Blake3,
            &runtime,
            Value::Null,
            "unittest",
            &contract,
            &manifest,
            &engine,
            &toolchain,
        )
        .await
        .expect("corrupt metadata must be a miss, not an error");
        assert!(result.is_none(), "corrupt metadata must not be served");
        let _ = fs::remove_dir_all(&cache_dir).await;

        // Case 2: valid metadata, but the wasm bytes do not match the
        // recorded hash → miss.
        let (contract, manifest, engine, toolchain) = test_fingerprints("wasm");
        let cache_dir = global_cache_entry_dir(
            "unittest", &contract, &manifest, &engine, &toolchain,
        );
        let wasm_bytes = b"fake wasm".to_vec();
        let precompiled_bytes = b"fake cwasm".to_vec();
        let mut record = build_contract_record(
            HashAlgorithm::Blake3,
            contract.clone(),
            manifest.clone(),
            &wasm_bytes,
            &precompiled_bytes,
            engine.clone(),
            toolchain.clone(),
        )
        .expect("record must be built");
        // Poison the record: the hash no longer describes the bytes.
        record.wasm_hash = hash_bytes(
            HashAlgorithm::Blake3,
            b"different bytes",
            "poisoned wasm hash",
        )
        .expect("hash must be computed");
        persist_global_cache_artifact(
            &cache_dir,
            &record,
            &wasm_bytes,
            &precompiled_bytes,
        )
        .await
        .expect("artifact must be persisted");
        let result = try_load_global_cache(
            HashAlgorithm::Blake3,
            &runtime,
            Value::Null,
            "unittest",
            &contract,
            &manifest,
            &engine,
            &toolchain,
        )
        .await
        .expect("corrupt wasm must be a miss, not an error");
        assert!(result.is_none(), "corrupt wasm must not be served");
        let _ = fs::remove_dir_all(&cache_dir).await;

        // Case 3: lookup under a toolchain key with no entry → miss.
        let (contract, manifest, engine, _) = test_fingerprints("toolchain");
        let (_, _, _, absent_toolchain) = test_fingerprints("absent");
        let result = try_load_global_cache(
            HashAlgorithm::Blake3,
            &runtime,
            Value::Null,
            "unittest",
            &contract,
            &manifest,
            &engine,
            &absent_toolchain,
        )
        .await
        .expect("absent entry must be a miss, not an error");
        assert!(result.is_none(), "unknown toolchain key must be a miss");
    }

    /// Pins for the contract payload wire format: base64 carrying a plain
    /// or zstd-compressed source, sniffed by magic number and bounded at
    /// [`MAX_CONTRACT_SOURCE_BYTES`] once decoded. The sniffing and the
    /// bound are consensus determinism — any drift between nodes breaks
    /// the compilation quorum.
    #[test]
    fn decode_contract_source_format_and_bounds() {
        // Plain roundtrip.
        let plain = b"fn contract() { /* logic */ }".to_vec();
        let encoded = BASE64_STANDARD.encode(&plain);
        let decoded =
            decode_contract_source(&encoded).expect("plain source must decode");
        assert_eq!(decoded, plain);

        // zstd roundtrip: the magic number selects decompression.
        let compressed =
            zstd::bulk::compress(&plain, 3).expect("compression must succeed");
        let encoded = BASE64_STANDARD.encode(&compressed);
        let decoded =
            decode_contract_source(&encoded).expect("zstd source must decode");
        assert_eq!(decoded, plain);

        // Truncated base64 is a payload error, never a build error.
        let truncated = &encoded[..encoded.len() - 1];
        let err = decode_contract_source(truncated)
            .expect_err("truncated base64 must fail");
        assert!(
            matches!(err, ContractSourceError::Base64DecodeFailed { .. }),
            "truncated base64 must fail with Base64DecodeFailed, got {err}"
        );

        // zstd magic followed by a corrupt payload is a decompression
        // failure, not a base64 one.
        let mut corrupt = ZSTD_MAGIC.to_vec();
        corrupt.extend_from_slice(&[0u8; 16]);
        let encoded = BASE64_STANDARD.encode(&corrupt);
        let err = decode_contract_source(&encoded)
            .expect_err("corrupt zstd payload must fail");
        assert!(
            matches!(
                err,
                ContractSourceError::SourceDecompressionFailed { .. }
            ),
            "corrupt zstd payload must fail with SourceDecompressionFailed, \
             got {err}"
        );

        // Zip-bomb: compresses far under the limit but expands past it;
        // the bounded decompressor must refuse it.
        let bomb = vec![b'x'; MAX_CONTRACT_SOURCE_BYTES + 1];
        let compressed =
            zstd::bulk::compress(&bomb, 3).expect("compression must succeed");
        assert!(
            compressed.len() <= MAX_CONTRACT_SOURCE_BYTES,
            "test premise: the bomb must compress under the limit"
        );
        let encoded = BASE64_STANDARD.encode(&compressed);
        let err =
            decode_contract_source(&encoded).expect_err("zip-bomb must fail");
        assert!(
            matches!(
                err,
                ContractSourceError::SourceDecompressionFailed { .. }
            ),
            "zip-bomb must fail with SourceDecompressionFailed, got {err}"
        );

        // A plain source past the limit is rejected by size.
        let oversized = vec![b'x'; MAX_CONTRACT_SOURCE_BYTES + 1];
        let encoded = BASE64_STANDARD.encode(&oversized);
        let err = decode_contract_source(&encoded)
            .expect_err("oversized plain source must fail");
        assert!(
            matches!(
                err,
                ContractSourceError::ContractSourceTooLarge { size, max }
                if size == MAX_CONTRACT_SOURCE_BYTES + 1
                    && max == MAX_CONTRACT_SOURCE_BYTES
            ),
            "oversized plain source must fail with ContractSourceTooLarge, \
             got {err}"
        );
    }

    /// Abort sweeps delete staging directories while a compile worker
    /// of the same node may still be writing into them (abort lands
    /// mid-persist). The write must survive: the deleter is single-shot,
    /// so recreating the directory and rewriting once can not meet it
    /// twice. Deterministic pin: writing into a missing directory
    /// succeeds (it failed with `NotFound` before the retry).
    #[tokio::test]
    async fn atomic_write_resurrects_missing_directory() {
        let root = tempfile::tempdir().expect("tempdir must be created");
        let dir = root.path().join("staging");
        assert!(
            !dir.exists(),
            "test premise: the staging directory must not exist yet"
        );
        let bytes = b"contract bytes";
        write_file_atomic(&dir, "contract.wasm", bytes)
            .await
            .expect("write into a missing directory must succeed");
        let back = fs::read(dir.join("contract.wasm"))
            .await
            .expect("bytes must be readable");
        assert_eq!(back, bytes, "resurrected write must hold exact bytes");
        // No temp siblings leak.
        let mut entries = fs::read_dir(&dir).await.expect("dir must list");
        let mut names = Vec::new();
        while let Some(entry) =
            entries.next_entry().await.expect("entry must read")
        {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        assert_eq!(
            names,
            vec!["contract.wasm".to_owned()],
            "only the target file must remain, got {names:?}"
        );
    }

    /// Normal path unchanged: exact bytes, no temp siblings left behind.
    #[tokio::test]
    async fn atomic_write_keeps_exact_bytes() {
        let root = tempfile::tempdir().expect("tempdir must be created");
        let dir = root.path().join("staging");
        fs::create_dir_all(&dir).await.expect("dir must be created");
        let bytes = vec![7u8; 1024];
        write_file_atomic(&dir, "contract.wasm", &bytes)
            .await
            .expect("write must succeed");
        write_file_atomic(&dir, "contract.wasm", &bytes)
            .await
            .expect("overwrite must succeed");
        let back = fs::read(dir.join("contract.wasm"))
            .await
            .expect("bytes must be readable");
        assert_eq!(back, bytes, "overwrite must hold exact bytes");
    }
}

#[cfg(test)]
mod resource_mapping_tests {
    use ave_contract_sdk::runtime::{
        ExecutionStats, ResourceKind, RuntimeError,
    };

    use super::{CompilerError, map_runtime_error_to_compiler_error};

    #[test]
    fn local_resource_limit_means_unavailable_compilers() {
        let err =
            map_runtime_error_to_compiler_error(RuntimeError::ResourceLimit {
                resource: ResourceKind::Table,
                details: "table growth denied".to_owned(),
            });
        assert!(matches!(err, CompilerError::CompilersUnavailable { .. }));
    }

    #[test]
    fn out_of_fuel_is_a_contract_failure() {
        let stats = ExecutionStats {
            fuel_consumed: 7,
            memory_bytes: 0,
            fuel_exhausted: true,
        };
        let err =
            map_runtime_error_to_compiler_error(RuntimeError::OutOfFuel {
                stats,
            });
        assert!(matches!(err, CompilerError::FuelLimitError { .. }));
    }
}

#[cfg(test)]
mod template_tests {
    use super::compilation_toml;

    #[test]
    fn contract_template_has_exact_version_and_no_local_path() {
        let manifest = compilation_toml();
        assert!(manifest.contains("ave-contract-sdk = \"=0.8.0\""));
        assert!(!manifest.contains("path ="));
        for forbidden in ["/home/", "/Users/", "C:\\", "D:\\"] {
            assert!(
                !manifest.contains(forbidden),
                "template must not contain developer path {forbidden}"
            );
        }
    }
}
