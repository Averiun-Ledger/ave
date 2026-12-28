//! Active drift guard for the toolchain registry: every recorded hash
//! must match the LIVE SDK template / frozen lockfile, never a copied
//! literal that can go stale silently.

use ave_common::build::{blake3_hex, pin_lockfile};
use ave_contract_sdk::runtime::{CONTRACT_CARGO_CONFIG, CONTRACT_CARGO_TOML};

fn live_template_hash() -> String {
    let mut bytes = CONTRACT_CARGO_TOML.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend_from_slice(CONTRACT_CARGO_CONFIG.as_bytes());
    blake3_hex(&bytes)
}

fn live_sdk_version() -> String {
    let manifest = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../ave-contract-sdk/Cargo.toml"),
    )
    .expect("read SDK manifest");
    manifest
        .lines()
        .find_map(|line| line.strip_prefix("version = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("SDK manifest version")
        .to_owned()
}

#[test]
fn registry_hashes_match_live_sdk_and_frozen_lock() {
    let template = live_template_hash();
    let sdk_version = live_sdk_version();
    assert!(!ave_common::governance::registry_ids().is_empty());
    for id in ave_common::governance::registry_ids() {
        let info = ave_common::governance::toolchain_info(id)
            .unwrap_or_else(|| panic!("registry id {id} has no entry"));
        assert_eq!(
            info.cargo_config_hash, template,
            "{id} cargo_config_hash is stale vs live SDK templates (template hash {template})"
        );
        assert_eq!(
            info.sdk_version, sdk_version,
            "{id} sdk_version is stale vs SDK Cargo.toml"
        );
        let lock = pin_lockfile(id)
            .unwrap_or_else(|| panic!("{id} has no frozen lockfile"));
        assert_eq!(
            info.lock_hash,
            blake3_hex(lock.content.as_bytes()),
            "{id} lock_hash is stale vs embedded frozen lockfile"
        );
    }
    assert!(ave_common::build::verify_registry_integrity().is_ok());
}
