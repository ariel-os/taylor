//! Signs an encoded `SUIT_Envelope` with a PEM-encoded EC private key, via `brody`.
//!
//! Promoted out of the CLI so library consumers can reuse the ES384/ES256 key-loading and
//! signing convenience without re-implementing it.
//!
//! ES384 (P-384) keys are recommended. ES256 (P-256) keys are still supported but no longer
//! recommended.

use std::fs;
use std::path::Path;

pub use brody::Signer;
use brody::{Algorithm, Error as BrodyError};

/// Loads a signing key from `pem`, trying ES384 then ES256 since the PEM itself doesn't name
/// its curve.
///
/// ES384 (P-384) is the recommended algorithm. ES256 (P-256) keys still load, but ES256 is
/// no longer recommended.
///
/// # Examples
///
/// ```
/// use taylor::sign::load_signer;
///
/// // Throwaway P-384 test key (PKCS8 PEM), generated solely for this example via:
/// // `openssl ecparam -name secp384r1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt`
/// const ES384_TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
/// MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDB06BrL2QfHEVxkG/oS
/// NoBUUH0RfYPvmOfXz66ZDBJEklNUsTzPAZlmsqQtdol/79yhZANiAASgxNuFj5Gw
/// IFukhPlStPwtisQ1qXo/2x5B3Pacxi4fKhp8D8lzBXJn274FrpcHdbduVoT0Pk+v
/// WVXSPaD4dVTzZl7m2QgcGhF/GpL66cZUbVeTD3KJyMv2l24DeRbuVPI=
/// -----END PRIVATE KEY-----";
///
/// let signer = load_signer(ES384_TEST_KEY_PEM).unwrap();
/// assert_eq!(signer.alg_id(), -35); // ES384
/// ```
pub fn load_signer(pem: &str) -> Result<Signer, BrodyError> {
    Signer::from_pem(pem, Algorithm::Es384).or_else(|_| Signer::from_pem(pem, Algorithm::Es256))
}

/// Reads the PEM key at `key_path` and returns `envelope_cbor` with a `COSE_Sign1`
/// authentication block appended over its digest.
///
/// ES384 keys are recommended; ES256 keys are still supported but no longer recommended.
///
/// # Errors
///
/// Returns [`BrodyError::Io`] if `key_path` can't be read, [`BrodyError::InvalidKey`] if the
/// PEM doesn't parse as ES384 or ES256, or [`BrodyError::InvalidEnvelope`] if `envelope_cbor`
/// isn't a well-formed `SUIT_Envelope`.
///
/// # Examples
///
/// ```
/// use serde_bytes::ByteBuf;
/// use taylor::encode::encode_envelope;
/// use taylor::manifest::{SuitAuthentication, SuitCommon, SuitDigest, SuitEnvelope, SuitManifest};
/// use taylor::sign::sign_envelope_with_key;
///
/// # const ES384_TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
/// # MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDB06BrL2QfHEVxkG/oS
/// # NoBUUH0RfYPvmOfXz66ZDBJEklNUsTzPAZlmsqQtdol/79yhZANiAASgxNuFj5Gw
/// # IFukhPlStPwtisQ1qXo/2x5B3Pacxi4fKhp8D8lzBXJn274FrpcHdbduVoT0Pk+v
/// # WVXSPaD4dVTzZl7m2QgcGhF/GpL66cZUbVeTD3KJyMv2l24DeRbuVPI=
/// # -----END PRIVATE KEY-----";
/// let key_path = std::env::temp_dir().join("taylor_sign_doctest_key.pem");
/// std::fs::write(&key_path, ES384_TEST_KEY_PEM).unwrap();
///
/// let components = vec![vec![ByteBuf::from(vec![0x00])]];
/// let envelope = SuitEnvelope {
///     auth_block: SuitAuthentication {
///         digest: SuitDigest { algorithm: "sha256".to_string(), digest: vec![0u8; 32] },
///         auth_blocks: vec![],
///     },
///     manifest: SuitManifest::new(1, SuitCommon::new(components, vec![])),
/// };
/// let envelope_cbor = encode_envelope(&envelope);
///
/// let signed = sign_envelope_with_key(&envelope_cbor, &key_path).unwrap();
/// assert!(signed.len() > envelope_cbor.len());
///
/// std::fs::remove_file(&key_path).unwrap();
/// ```
pub fn sign_envelope_with_key(
    envelope_cbor: &[u8],
    key_path: &Path,
) -> Result<Vec<u8>, BrodyError> {
    let pem = fs::read_to_string(key_path)?;
    sign_envelope_with_pem(envelope_cbor, &pem)
}

/// Returns `envelope_cbor` with a `COSE_Sign1` authentication block appended over its digest,
/// signed with the PEM-encoded ES384 or ES256 private key in `pem`.
///
/// ES384 keys are recommended; ES256 keys are still supported but no longer recommended.
///
/// # Errors
///
/// Returns [`BrodyError::InvalidKey`] if `pem` doesn't parse as ES384 or ES256, or
/// [`BrodyError::InvalidEnvelope`] if `envelope_cbor` isn't a well-formed `SUIT_Envelope`.
///
/// # Examples
///
/// ```
/// use taylor::sign::sign_envelope_with_pem;
///
/// // Not a valid PEM key, so loading the signer fails before the envelope is read.
/// assert!(sign_envelope_with_pem(&[0x00], "not a pem").is_err());
/// ```
pub fn sign_envelope_with_pem(envelope_cbor: &[u8], pem: &str) -> Result<Vec<u8>, BrodyError> {
    let signer = load_signer(pem)?;
    brody::sign_envelope(envelope_cbor, &signer)
}
