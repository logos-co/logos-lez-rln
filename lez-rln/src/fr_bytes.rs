//! 32-byte little-endian canonical encoding of BN254 scalar field elements —
//! the wire format for commitments, leaves, and roots shared with on-chain
//! state and the guest's Poseidon implementation.

use rln::prelude::{CanonicalDeserialize, CanonicalSerialize, Fr};

/// Serializes a field element to its 32-byte little-endian canonical form.
pub fn fr_to_bytes_le(fr: &Fr) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    fr.serialize_compressed(bytes.as_mut_slice())
        .expect("Fr canonical form is exactly 32 bytes");
    bytes
}

/// Parses a 32-byte little-endian value as a field element.
///
/// Returns `None` if the value is non-canonical (>= the BN254 scalar field
/// modulus); callers rely on this as a canonicity guard, never reduce.
pub fn bytes_le_to_fr(bytes: &[u8; 32]) -> Option<Fr> {
    Fr::deserialize_compressed(bytes.as_slice()).ok()
}

/// Parses 64 hex characters, with an optional `0x`, as the 32-byte
/// little-endian form of a field element, refusing a non-canonical value as
/// [`bytes_le_to_fr`] does.
pub fn field_bytes_from_hex(raw: &str) -> Result<[u8; 32], String> {
    let digits = raw.trim();
    let digits = digits.strip_prefix("0x").unwrap_or(digits);
    if digits.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", digits.len()));
    }
    let bytes: [u8; 32] = hex::decode(digits)
        .map_err(|e| format!("not hex: {e}"))?
        .try_into()
        .expect("64 hex characters decode to 32 bytes");
    bytes_le_to_fr(&bytes)
        .map(|_| bytes)
        .ok_or_else(|| "not a BN254 field element: at or above the modulus".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_of_a_field_element_parses_with_or_without_0x() {
        let bytes = fr_to_bytes_le(&Fr::from(12_345_678_u64));
        let digits = hex::encode(bytes);
        assert_eq!(field_bytes_from_hex(&digits), Ok(bytes));
        assert_eq!(field_bytes_from_hex(&format!("0x{digits}")), Ok(bytes));
        assert_eq!(field_bytes_from_hex(&format!(" {digits}\n")), Ok(bytes));
    }

    #[test]
    fn hex_of_the_wrong_length_is_refused() {
        assert!(field_bytes_from_hex("").is_err());
        assert!(field_bytes_from_hex(&"00".repeat(31)).is_err());
        assert!(field_bytes_from_hex(&"00".repeat(33)).is_err());
        assert!(field_bytes_from_hex("0x").is_err());
    }

    #[test]
    fn non_hex_is_refused() {
        assert!(field_bytes_from_hex(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn hex_at_or_above_the_modulus_is_refused() {
        assert!(field_bytes_from_hex(&"ff".repeat(32)).is_err());
    }

    #[test]
    fn round_trip() {
        let fr = Fr::from(12_345_678_u64);
        let bytes = fr_to_bytes_le(&fr);
        assert_eq!(bytes_le_to_fr(&bytes), Some(fr));
    }

    #[test]
    fn rejects_non_canonical() {
        assert_eq!(bytes_le_to_fr(&[0xff; 32]), None);
    }
}
