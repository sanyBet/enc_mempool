//! Strict offline inspection of the EIP-1559 transactions accepted in round two.
use alloy_consensus::{Transaction, TxEnvelope};
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::keccak256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxInfo {
    pub hash: [u8; 32],
    pub sender: [u8; 20],
}

/// Validate the canonical signed bytes and recover their Ethereum sender.
/// Chain selection is explicit; this does not check nonce, funds, or execution.
pub fn inspect(raw: &[u8], chain_id: u64) -> Result<TxInfo, String> {
    let mut input = raw;
    let envelope = TxEnvelope::decode_2718(&mut input).map_err(|e| e.to_string())?;
    if !input.is_empty() || envelope.encoded_2718() != raw {
        return Err("noncanonical transaction encoding or trailing bytes".into());
    }
    let TxEnvelope::Eip1559(signed) = envelope else {
        return Err("round two requires an EIP-1559 transaction".into());
    };
    if signed.tx().chain_id() != Some(chain_id) {
        return Err("transaction chain ID does not match envelope".into());
    }
    if signed.signature().normalize_s().is_some() {
        return Err("noncanonical high-s signature".into());
    }
    let sender = signed.recover_signer().map_err(|e| e.to_string())?;
    Ok(TxInfo {
        hash: keccak256(raw).0,
        sender: sender.0 .0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_fixtures_match_hash_and_recovered_sender() {
        for text in [
            include_str!("../tests/fixtures/a.txt"),
            include_str!("../tests/fixtures/b.txt"),
            include_str!("../tests/fixtures/c.txt"),
        ] {
            let lines: Vec<_> = text.lines().collect();
            let raw = hex::decode(lines[0]).unwrap();
            let inspected = inspect(&raw, 31337).unwrap();
            assert_eq!(hex::encode(inspected.hash), lines[1]);
            assert_eq!(hex::encode(inspected.sender), lines[2]);
        }
    }

    #[test]
    fn high_s_and_zero_scalar_signatures_fail() {
        let raw = hex::decode(
            include_str!("../tests/fixtures/a.txt")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        let mut high_s = raw.clone();
        let s_start = high_s.len() - 32;
        high_s[s_start..].copy_from_slice(
            &hex::decode("b9c84638d841e2c6be47b2e18d3b3a97e2de0f9484071cfc7efe01276660b1d2")
                .unwrap(),
        );
        assert!(inspect(&high_s, 31337).is_err());
        let mut invalid_r = raw.clone();
        let r_start = invalid_r.len() - 65;
        invalid_r[r_start..r_start + 32].fill(0xff);
        assert!(inspect(&invalid_r, 31337).is_err());
        let mut zero_s = raw;
        zero_s[s_start..].fill(0);
        assert!(inspect(&zero_s, 31337).is_err());
    }

    #[test]
    fn wrong_chain_truncation_trailing_bytes_and_unsupported_type_fail() {
        let raw = hex::decode(
            include_str!("../tests/fixtures/a.txt")
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        assert!(inspect(&raw, 1).is_err());
        assert!(inspect(&raw[..raw.len() - 1], 31337).is_err());
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(inspect(&trailing, 31337).is_err());
        let mut wrong_type = raw;
        wrong_type[0] = 1;
        assert!(inspect(&wrong_type, 31337).is_err());
    }
}
