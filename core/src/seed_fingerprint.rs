//! Fingerprint of the inputs that shape `ave-ledger-verify`'s forensic
//! seed database. Ungated so the verifier tests can validate the seed
//! manifest without enabling the `test` feature on `ave-core`.

/// Current seed fingerprint schema. Bump when the generator logic or
/// scenario matrix changes in a way not captured by the hashed inputs.
pub const SEED_FINGERPRINT_SCHEMA: &str = "ave-ledger-seed-v1";

/// Fingerprint over the seed config, test contract fixtures, contract
/// template, frozen lockfile and default pin. Stored in `manifest.json`
/// and recomputed by the E2E tests so a stale seed fails fast under
/// `cargo test` instead of surfacing later as confusing mismatches.
pub fn seed_fingerprint(seed_config: &str) -> String {
    fn field(buf: &mut Vec<u8>, name: &str, value: &str) {
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(value.as_bytes());
        buf.push(0);
    }
    let mut buf = Vec::new();
    field(&mut buf, "schema", SEED_FINGERPRINT_SCHEMA);
    field(&mut buf, "config", seed_config);
    field(
        &mut buf,
        "generator",
        include_str!("../tests/ledger_seed.rs"),
    );
    field(
        &mut buf,
        "contract_fixtures",
        include_str!("test_contracts.rs"),
    );
    field(
        &mut buf,
        "contract_template_toml",
        ave_contract_sdk::runtime::CONTRACT_CARGO_TOML,
    );
    field(
        &mut buf,
        "contract_template_config",
        ave_contract_sdk::runtime::CONTRACT_CARGO_CONFIG,
    );
    field(
        &mut buf,
        "lockfile",
        ave_common::build::shared_contract_lockfile(),
    );
    field(&mut buf, "default_pin", ave_common::governance::DEFAULT_PIN);
    ave_common::build::blake3_hex(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_fingerprint_changes_when_config_changes() {
        let base = seed_fingerprint("{\"scenarios\":{\"gov_member\":true}}");
        assert_eq!(
            base,
            seed_fingerprint("{\"scenarios\":{\"gov_member\":true}}")
        );
        assert_ne!(
            base,
            seed_fingerprint("{\"scenarios\":{\"gov_member\":false}}")
        );
        assert_eq!(base.len(), 64);
    }
}
