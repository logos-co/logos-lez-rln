//! 32-byte little-endian canonical encoding of BN254 scalar field elements —
//! the wire format for commitments, leaves, and roots shared with on-chain
//! state and the guest's Poseidon implementation.

use std::fmt;

use rln::prelude::{CanonicalDeserialize, CanonicalSerialize, Fr};

/// Error returned when validating a 32-byte little-endian BN254 scalar field
/// element (`Fr`) or commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldElementError {
    /// The 32-byte little-endian integer is at or above the BN254 `Fr` modulus.
    OutOfField,
    /// The value is zero where a non-zero field element (e.g. `id_commitment`)
    /// is required.
    Zero,
    /// Hex decoding or length error.
    InvalidHex(String),
}

impl fmt::Display for FieldElementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfField => {
                f.write_str("not a valid BN254 field element: at or above the modulus")
            }
            Self::Zero => f.write_str("BN254 field element must not be zero"),
            Self::InvalidHex(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for FieldElementError {}

/// A validated canonical 32-byte little-endian BN254 scalar field element (`< Fr::MODULUS`).
///
/// Mirrors the zkVM guest's `validate_field_element` check so invalid field
/// inputs fail fast on the client before deriving PDAs or submitting transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FieldElement([u8; 32]);

impl FieldElement {
    /// Validates 32 little-endian bytes as a canonical BN254 `Fr` element (`< modulus`).
    pub fn from_le_bytes(bytes: &[u8; 32]) -> Result<Self, FieldElementError> {
        bytes_le_to_fr(bytes)
            .map(|_| Self(*bytes))
            .ok_or(FieldElementError::OutOfField)
    }

    /// Wraps an already-valid `Fr` in its canonical 32-byte little-endian representation.
    pub fn from_fr(fr: &Fr) -> Self {
        Self(fr_to_bytes_le(fr))
    }

    /// Parses 64 hex characters (with optional `0x`) as a canonical BN254 `Fr` element.
    pub fn from_hex(raw: &str) -> Result<Self, FieldElementError> {
        let bytes = decode_hex32(raw)?;
        Self::from_le_bytes(&bytes)
    }

    /// Returns the canonical 32-byte little-endian representation.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Consumes the wrapper and returns the canonical 32-byte little-endian bytes.
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Decodes into `rln::prelude::Fr` (infallible because `self` is validated).
    pub fn to_fr(self) -> Fr {
        bytes_le_to_fr(&self.0).expect("FieldElement invariant: bytes are canonical Fr")
    }

    /// Returns `true` if the element is zero.
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }
}

impl AsRef<[u8; 32]> for FieldElement {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<&Fr> for FieldElement {
    fn from(fr: &Fr) -> Self {
        Self::from_fr(fr)
    }
}

impl TryFrom<[u8; 32]> for FieldElement {
    type Error = FieldElementError;

    fn try_from(bytes: [u8; 32]) -> Result<Self, Self::Error> {
        Self::from_le_bytes(&bytes)
    }
}

/// A validated non-zero canonical BN254 scalar field element (`0 < x < Fr::MODULUS`).
///
/// Used for `id_commitment`: zero is the empty-leaf value in the RLN tree and
/// is rejected by the guest's `Register` handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroFieldElement(FieldElement);

impl NonZeroFieldElement {
    /// Validates 32 little-endian bytes as a canonical, non-zero BN254 `Fr` element.
    pub fn from_le_bytes(bytes: &[u8; 32]) -> Result<Self, FieldElementError> {
        let felt = FieldElement::from_le_bytes(bytes)?;
        Self::from_field_element(felt)
    }

    /// Promotes a validated [`FieldElement`], rejecting zero.
    pub fn from_field_element(felt: FieldElement) -> Result<Self, FieldElementError> {
        if felt.is_zero() {
            return Err(FieldElementError::Zero);
        }
        Ok(Self(felt))
    }

    /// Parses 64 hex characters (with optional `0x`) as a non-zero canonical BN254 `Fr` element.
    pub fn from_hex(raw: &str) -> Result<Self, FieldElementError> {
        let felt = FieldElement::from_hex(raw)?;
        Self::from_field_element(felt)
    }

    /// Returns the underlying validated [`FieldElement`].
    pub const fn as_field_element(&self) -> FieldElement {
        self.0
    }

    /// Returns the canonical 32-byte little-endian representation.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Consumes the wrapper and returns the canonical 32-byte little-endian bytes.
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Decodes into `rln::prelude::Fr`.
    pub fn to_fr(self) -> Fr {
        self.0.to_fr()
    }
}

impl AsRef<[u8; 32]> for NonZeroFieldElement {
    fn as_ref(&self) -> &[u8; 32] {
        self.as_bytes()
    }
}

impl From<NonZeroFieldElement> for FieldElement {
    fn from(v: NonZeroFieldElement) -> Self {
        v.0
    }
}

impl TryFrom<[u8; 32]> for NonZeroFieldElement {
    type Error = FieldElementError;

    fn try_from(bytes: [u8; 32]) -> Result<Self, Self::Error> {
        Self::from_le_bytes(&bytes)
    }
}

/// Validates 32 little-endian bytes as a canonical BN254 scalar field element (`< Fr::MODULUS`).
pub fn validate_field_element(bytes: &[u8; 32]) -> Result<FieldElement, FieldElementError> {
    FieldElement::from_le_bytes(bytes)
}

/// Validates 32 little-endian bytes as a non-zero canonical BN254 scalar field element
/// (`0 < x < Fr::MODULUS`), matching the guest's `id_commitment` requirements.
pub fn validate_commitment(bytes: &[u8; 32]) -> Result<NonZeroFieldElement, FieldElementError> {
    NonZeroFieldElement::from_le_bytes(bytes)
}

fn decode_hex32(raw: &str) -> Result<[u8; 32], FieldElementError> {
    let digits = raw.trim();
    let digits = digits.strip_prefix("0x").unwrap_or(digits);
    if digits.len() != 64 {
        return Err(FieldElementError::InvalidHex(format!(
            "expected 64 hex characters, got {}",
            digits.len()
        )));
    }
    let bytes: [u8; 32] = hex::decode(digits)
        .map_err(|e| FieldElementError::InvalidHex(format!("not hex: {e}")))?
        .try_into()
        .expect("64 hex characters decode to 32 bytes");
    Ok(bytes)
}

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
    FieldElement::from_hex(raw)
        .map(FieldElement::to_bytes)
        .map_err(|e| e.to_string())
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

    /// BN254 scalar field prime `r` in 32-byte little-endian representation:
    /// 21888242871839275222246405745257275088548364400416034343698204186575808495617
    const BN254_FR_MODULUS_LE: [u8; 32] = [
        0x01, 0x00, 0x00, 0xf0, 0x93, 0xf5, 0xe1, 0x43, 0x91, 0x70, 0xb9, 0x79, 0x48, 0xe8, 0x33,
        0x28, 0x5d, 0x58, 0x81, 0x81, 0xb6, 0x45, 0x50, 0xb8, 0x29, 0xa0, 0x31, 0xe1, 0x72, 0x4e,
        0x64, 0x30,
    ];

    #[test]
    fn field_element_accepts_zero_and_modulus_minus_one() {
        let zero = validate_field_element(&[0u8; 32]).expect("0 is in Fr");
        assert!(zero.is_zero());
        assert_eq!(zero.to_fr(), Fr::from(0u64));

        let mut max_valid = BN254_FR_MODULUS_LE;
        max_valid[0] = 0x00; // modulus - 1
        assert_eq!(max_valid, fr_to_bytes_le(&(-Fr::from(1u64))));
        let felt = validate_field_element(&max_valid).expect("modulus - 1 is in Fr");
        assert_eq!(felt.to_bytes(), max_valid);
        assert_eq!(felt.to_fr(), -Fr::from(1u64));

        let nz = validate_commitment(&max_valid).expect("modulus - 1 is non-zero in Fr");
        assert_eq!(nz.to_bytes(), max_valid);
    }

    #[test]
    fn field_element_rejects_modulus_and_above() {
        assert_eq!(
            validate_field_element(&BN254_FR_MODULUS_LE),
            Err(FieldElementError::OutOfField)
        );
        let mut modulus_plus_one = BN254_FR_MODULUS_LE;
        modulus_plus_one[0] = 0x02;
        assert_eq!(
            validate_field_element(&modulus_plus_one),
            Err(FieldElementError::OutOfField)
        );
        assert_eq!(
            validate_field_element(&[0xff; 32]),
            Err(FieldElementError::OutOfField)
        );
        assert_eq!(
            validate_commitment(&BN254_FR_MODULUS_LE),
            Err(FieldElementError::OutOfField)
        );
        assert_eq!(
            validate_commitment(&[0xff; 32]),
            Err(FieldElementError::OutOfField)
        );
    }

    #[test]
    fn commitment_rejects_zero() {
        assert_eq!(
            validate_commitment(&[0u8; 32]),
            Err(FieldElementError::Zero)
        );
        assert_eq!(
            NonZeroFieldElement::from_hex(&"00".repeat(32)),
            Err(FieldElementError::Zero)
        );
    }
}
