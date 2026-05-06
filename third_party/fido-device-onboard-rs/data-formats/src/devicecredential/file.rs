use crate::{
    constants::{HashType, PublicKeyType},
    errors::Error,
    types::HMac,
    types::{Guid, Hash, RendezvousInfo},
    DeviceCredential, ProtocolVersion,
};

use aws_nitro_enclaves_cose::{
    crypto::MessageDigest as CoseMessageDigest,
    crypto::SignatureAlgorithm,
    error::CoseError,
};
use openssl::{pkey::PKey, sign::Signer};
use serde::{Deserialize, Serialize};
use serde_tuple::Serialize_tuple;

use anyhow::{anyhow, bail, Context, Result};
use uefi::proto::tcg::tpm2_x64_bindings::*;
use uefi_raw::Status;

// EDK2-exported helpers. Names kept verbatim to match the existing C symbols.
extern "C" {
    pub fn Tpm2CreatePrimary(
        AuthHandle: TPMI_RH_HIERARCHY,
        AuthSession: *const TPMS_AUTH_COMMAND,
        InSensitive: *const TPM2B_SENSITIVE_CREATE,
        InPublic: *const TPM2B_PUBLIC,
        OutsideInfo: *const TPM2B_DATA,
        CreationPCR: *const TPML_PCR_SELECTION,
        ObjectHandle: *mut TPM_HANDLE,
        OutPublic: *mut TPM2B_PUBLIC,
        CreationData: *mut TPM2B_CREATION_DATA,
        CreationHash: *mut TPM2B_DIGEST,
        CreationTicket: *mut TPMT_TK_CREATION,
        Name: *mut TPM2B_NAME,
    ) -> Status;
    pub fn Tpm2Load(
        ParentHandle: TPMI_DH_OBJECT,
        AuthSession: *const TPMS_AUTH_COMMAND,
        InPrivate: *mut TPM2B_PRIVATE,
        InPublic: *mut TPM2B_PUBLIC,
        ObjectHandle: *mut TPM_HANDLE,
        Name: *mut TPM2B_NAME,
    ) -> Status;
    pub fn Tpm2HMAC(
        ObjectHandle: TPMI_DH_OBJECT,
        AuthSession: *const TPMS_AUTH_COMMAND,
        InBuffer: *mut TPM2B_MAX_BUFFER,
        HashAlg: TPMI_ALG_HASH,
        OutHMAC: *mut TPM2B_DIGEST,
    ) -> Status;
    pub fn Tpm2Sign(
        ObjectHandle: TPMI_DH_OBJECT,
        AuthSession: *const TPMS_AUTH_COMMAND,
        Digest: *const TPM2B_DIGEST,
        InScheme: *const TPMT_SIG_SCHEME,
        Validation: *const TPMT_TK_HASHCHECK,
        Signature: *mut TPMT_SIGNATURE,
    ) -> Status;
    pub fn TPM2B_PUBLIC_Unmashal(
        Buffer: *const u8,
        BufferSize: u16,
        OutPublic: *mut TPM2B_PUBLIC,
    ) -> Status;
    pub fn TPM2B_PRIVATE_Unmashal(
        Buffer: *const u8,
        BufferSize: u16,
        PrivateInfo: *mut TPM2B_PRIVATE,
    ) -> Status;
    pub fn Tpm2FlushContext(FlushHandle: TPMI_DH_CONTEXT) -> Status;
}

#[derive(Debug, Serialize, Deserialize)]
pub enum KeyStorage {
    Plain {
        hmac_secret: Vec<u8>,
        private_key: Vec<u8>,
    },
    Tpm {
        signing_public: Vec<u8>,
        signing_private: Vec<u8>,
        hmac_public: Vec<u8>,
        hmac_private: Vec<u8>,
    },
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Try to flush a TPM transient handle, logging (but not propagating) failures.
/// Used on cleanup paths where we already have an error to propagate.
#[inline]
fn flush_quietly(handle: TPMI_DH_CONTEXT, what: &str) {
    let s = unsafe { Tpm2FlushContext(handle) };
    if s != Status::SUCCESS {
        log::warn!("Tpm2FlushContext({what}) failed: {s:?}");
    }
}

/// Default TPM2B_DIGEST/AUTH-style empty value.
#[inline]
fn empty_digest() -> TPM2B_DIGEST {
    TPM2B_DIGEST {
        size: 0,
        buffer: [0; 64],
    }
}

/// Standard PW session block used by every command in this file.
#[inline]
fn pw_session() -> TPMS_AUTH_COMMAND {
    TPMS_AUTH_COMMAND {
        sessionHandle: TPM_RS_PW,
        nonce: empty_digest(),
        sessionAttributes: TPMA_SESSION {
            _bitfield_align_1: [],
            _bitfield_1: Default::default(),
        },
        hmac: empty_digest(),
    }
}

#[inline]
fn empty_pcr_selection() -> TPML_PCR_SELECTION {
    TPML_PCR_SELECTION {
        count: 0,
        pcrSelections: [TPMS_PCR_SELECTION {
            hash: TPM_ALG_NULL,
            sizeofSelect: 0,
            pcrSelect: [0; 3],
        }; 5],
    }
}

/// Map a TPM hash algorithm constant to the FDO `HashType`.
fn hashtype_from_tpm(alg: TPMI_ALG_HASH) -> Result<HashType> {
    match alg {
        TPM_ALG_SHA256 => Ok(HashType::Sha256),
        TPM_ALG_SHA384 => Ok(HashType::Sha384),
        other => bail!("Unsupported TPM hash algorithm: {other:?}"),
    }
}


// ---------------------------------------------------------------------------
// Primary key (storage hierarchy) creation
// ---------------------------------------------------------------------------

/// Create a transient storage primary key under the OWNER hierarchy.
/// The caller owns the returned `TPM_HANDLE` and is responsible for flushing
/// it (directly or via the `TpmCoseSigner::Drop` impl).
fn get_semi_tpm_primary() -> Result<TPM_HANDLE> {
    let primary_template = semi_tpm_primary_key_template()
        .map_err(|e| anyhow!("semi_tpm_primary_key_template failed: {e}"))?;

    let session = pw_session();
    let in_sensitive = TPM2B_SENSITIVE_CREATE {
        size: 0,
        sensitive: TPMS_SENSITIVE_CREATE {
            userAuth: TPM2B_AUTH { size: 0, buffer: [0; 64] },
            data: TPM2B_SENSITIVE_DATA { size: 0, buffer: [0; 128] },
        },
    };
    let outside_info = TPM2B_DATA { size: 0, buffer: [0; 66] };
    let creation_pcr = empty_pcr_selection();

    let mut primary_handle: TPM_HANDLE = 0;
    let mut out_public = TPM2B_PUBLIC {
        size: 0,
        publicArea: unsafe { core::mem::zeroed() },
    };
    let mut creation_data = TPM2B_CREATION_DATA {
        size: 0,
        creationData: TPMS_CREATION_DATA {
            pcrSelect: empty_pcr_selection(),
            pcrDigest: empty_digest(),
            locality: TPMA_LOCALITY {
                _bitfield_align_1: [],
                _bitfield_1: Default::default(),
            },
            parentNameAlg: TPM_ALG_NULL,
            parentName: TPM2B_NAME { size: 0, name: [0; 66] },
            parentQualifiedName: TPM2B_NAME { size: 0, name: [0; 66] },
            outsideInfo: TPM2B_DATA { size: 0, buffer: [0; 66] },
        },
    };
    let mut creation_hash = empty_digest();
    let mut creation_ticket = TPMT_TK_CREATION {
        tag: 0,
        hierarchy: 0,
        digest: empty_digest(),
    };
    let mut name = TPM2B_NAME { size: 0, name: [0; 66] };
    let status = unsafe {
        Tpm2CreatePrimary(
            TPM_RH_OWNER,
            &session,
            &in_sensitive,
            &primary_template,
            &outside_info,
            &creation_pcr,
            &mut primary_handle,
            &mut out_public,
            &mut creation_data,
            &mut creation_hash,
            &mut creation_ticket,
            &mut name,
        )
    };
    if status != Status::SUCCESS {
        bail!("Tpm2CreatePrimary failed: {status:?}");
    }
    Ok(primary_handle)
}

// ---------------------------------------------------------------------------
// HMAC (KeyStorage::Tpm path)
// ---------------------------------------------------------------------------

impl KeyStorage {
    pub fn perform_hmac(&self, data: &[u8], hmac_type: HashType) -> Result<HMac> {
        match self {
            KeyStorage::Plain { ref hmac_secret, .. } => {
                let hmac_key = PKey::hmac(hmac_secret)?;
                let mut hmac_signer = Signer::new(hmac_type.get_md(), &hmac_key)?;
                hmac_signer.update(data)?;
                let ov_hmac = hmac_signer.sign_to_vec()?;
                HMac::from_digest(hmac_type, ov_hmac)
                    .map_err(|e| anyhow!("HMac::from_digest failed: {e}"))
            }
            KeyStorage::Tpm { hmac_public, hmac_private, .. } => {
                let primary_handle = get_semi_tpm_primary()?;

                // From here on out, ANY error must flush primary_handle.
                let result = (|| -> Result<HMac> {
                    // ---- Unmarshal the public/private blobs ----
                    let mut hmac_pub = TPM2B_PUBLIC {
                        size: 0,
                        publicArea: unsafe { core::mem::zeroed() },
                    };
                    if hmac_public.len() > u16::MAX as usize {
                        bail!("hmac_public is unreasonably large ({} bytes)", hmac_public.len());
                    }
                    let s = unsafe {
                        TPM2B_PUBLIC_Unmashal(
                            hmac_public.as_ptr(),
                            hmac_public.len() as u16,
                            &mut hmac_pub,
                        )
                    };
                    if s != Status::SUCCESS {
                        bail!("TPM2B_PUBLIC_Unmashal(hmac_public) failed: {s:?}");
                    }

                    let mut hmac_priv = TPM2B_PRIVATE {
                        size: 0,
                        buffer: [0; 908],
                    };
                    if hmac_private.len() > hmac_priv.buffer.len() {
                        bail!(
                            "hmac_private ({} bytes) exceeds TPM2B_PRIVATE buffer ({})",
                            hmac_private.len(),
                            hmac_priv.buffer.len()
                        );
                    }
                    let s = unsafe {
                        TPM2B_PRIVATE_Unmashal(
                            hmac_private.as_ptr(),
                            hmac_private.len() as u16,
                            &mut hmac_priv,
                        )
                    };
                    if s != Status::SUCCESS {
                        bail!("TPM2B_PRIVATE_Unmashal(hmac_private) failed: {s:?}");
                    }

                    let key_type = hmac_pub.publicArea.type_;
                    if  key_type != TPM_ALG_KEYEDHASH {
                        bail!(
                            "Unsupported HMAC key type {key_type} (expected TPM_ALG_KEYEDHASH)",
                        );
                    }
                    let scheme = unsafe { hmac_pub.publicArea.parameters.keyedHashDetail.scheme };
                    let scheme_id = scheme.scheme; 
                    if scheme_id != TPM_ALG_HMAC {
                        bail!("HMAC key has non-HMAC scheme: {scheme_id}");
                    }
                    let key_hash_alg = unsafe { scheme.details.hmac }.hashAlg;
                    let key_hash_type = hashtype_from_tpm(key_hash_alg)?;

                    // The caller's requested hash type must agree with the key's scheme;
                    // disagreement would silently produce a wrong HMAC otherwise.
                    if key_hash_type != hmac_type {
                        bail!(
                            "Requested HMAC hash {hmac_type:?} does not match key's hash {key_hash_type:?}"
                        );
                    }

                    // ---- Load the HMAC key ----
                    let session = pw_session();
                    let mut hmac_handle: TPM_HANDLE = 0;
                    let mut name = TPM2B_NAME { size: 0, name: [0; 66] };
                    let s = unsafe {
                        Tpm2Load(
                            primary_handle,
                            &session,
                            &mut hmac_priv,
                            &mut hmac_pub,
                            &mut hmac_handle,
                            &mut name,
                        )
                    };
                    if s != Status::SUCCESS {
                        bail!("Tpm2Load(hmac key) failed: {s:?}");
                    }

                    // From here, also flush hmac_handle on error.
                    let inner = (|| -> Result<HMac> {
                        // ---- Build the input buffer ----
                        if data.len() > MAX_DIGEST_BUFFER as usize {
                            bail!(
                                "HMAC input ({} bytes) exceeds TPM single-shot limit ({})",
                                data.len(),
                                MAX_DIGEST_BUFFER
                            );
                        }
                        let mut in_buf = TPM2B_MAX_BUFFER {
                            size: data.len() as u16,
                            buffer: [0; 1024],
                        };
                        in_buf.buffer[..data.len()].copy_from_slice(data);

                        let mut out_hmac = empty_digest();
                        // FIX C5: use the hash algorithm derived from the key, NOT a hardcoded SHA256.
                        let s = unsafe {
                            Tpm2HMAC(
                                hmac_handle,
                                &session,
                                &mut in_buf,
                                key_hash_alg,
                                &mut out_hmac,
                            )
                        };
                        if s != Status::SUCCESS {
                            bail!("Tpm2HMAC failed: {s:?}");
                        }

                        let hmac_bytes =
                            out_hmac.buffer[..out_hmac.size as usize].to_vec();
                        HMac::from_digest(key_hash_type, hmac_bytes)
                            .map_err(|e| anyhow!("HMac::from_digest failed: {e}"))
                    })();

                    flush_quietly(hmac_handle, "hmac_handle");
                    inner
                })();

                flush_quietly(primary_handle, "primary_handle");
                result
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public-key templates
// ---------------------------------------------------------------------------

/// Build a TPM2B_PUBLIC template for an HMAC keyedHash key with the requested
/// hash algorithm.
pub fn semi_tpm_hmac_key_template(keytype: PublicKeyType) -> Result<TPM2B_PUBLIC> {
    let hash_alg = match keytype {
        PublicKeyType::SECP256R1 => TPM_ALG_SHA256,
        PublicKeyType::SECP384R1 => TPM_ALG_SHA384,
        other => bail!("Unsupported HMAC key type: {other:?}"),
    };
    let name_alg = hash_alg;

    let mut public = TPM2B_PUBLIC {
        size: 0,
        publicArea: TPMT_PUBLIC {
            type_: TPM_ALG_KEYEDHASH,
            nameAlg: name_alg,
            objectAttributes: TPMA_OBJECT {
                _bitfield_align_1: [],
                _bitfield_1: Default::default(),
            },
            authPolicy: empty_digest(),
            parameters: TPMU_PUBLIC_PARMS {
                keyedHashDetail: TPMS_KEYEDHASH_PARMS {
                    scheme: TPMT_KEYEDHASH_SCHEME {
                        scheme: TPM_ALG_HMAC,
                        details: TPMU_SCHEME_KEYEDHASH {
                            hmac: TPMS_SCHEME_HMAC { hashAlg: hash_alg },
                        },
                    },
                },
            },
            unique: TPMU_PUBLIC_ID {
                keyedHash: empty_digest(),
            },
        },
    };

    public.publicArea.objectAttributes.set_fixedTPM(1);
    public.publicArea.objectAttributes.set_fixedParent(1);
    public.publicArea.objectAttributes.set_sensitiveDataOrigin(1);
    public.publicArea.objectAttributes.set_userWithAuth(1);
    public.publicArea.objectAttributes.set_restricted(0);
    public.publicArea.objectAttributes.set_sign(1);
    Ok(public)
}

pub fn semi_tpm_primary_key_template() -> Result<TPM2B_PUBLIC, Error> {
    let mut primary = TPM2B_PUBLIC {
        size: 0,
        publicArea: TPMT_PUBLIC {
            type_: TPM_ALG_ECC,
            nameAlg: TPM_ALG_SHA256,
            objectAttributes: TPMA_OBJECT {
                _bitfield_align_1: [],
                _bitfield_1: Default::default(),
            },
            authPolicy: empty_digest(),
            parameters: TPMU_PUBLIC_PARMS {
                eccDetail: TPMS_ECC_PARMS {
                    symmetric: TPMT_SYM_DEF_OBJECT {
                        algorithm: TPM_ALG_AES,
                        keyBits: TPMU_SYM_KEY_BITS { aes: 128 },
                        mode: TPMU_SYM_MODE { aes: TPM_ALG_CFB },
                    },
                    scheme: TPMT_ECC_SCHEME {
                        scheme: TPM_ALG_NULL,
                        details: TPMU_SIG_SCHEME {
                            ecdsa: TPMS_SCHEME_SIGHASH { hashAlg: TPM_ALG_NULL },
                        },
                    },
                    curveID: TPM_ECC_NIST_P256,
                    kdf: TPMT_KDF_SCHEME {
                        scheme: TPM_ALG_NULL,
                        details: TPMU_KDF_SCHEME {
                            kdf2: TPMS_SCHEME_KDF2 { hashAlg: TPM_ALG_NULL },
                        },
                    },
                },
            },
            unique: TPMU_PUBLIC_ID {
                ecc: TPMS_ECC_POINT {
                    x: TPM2B_ECC_PARAMETER { size: 0, buffer: [0; 32] },
                    y: TPM2B_ECC_PARAMETER { size: 0, buffer: [0; 32] },
                },
            },
        },
    };

    primary.publicArea.objectAttributes.set_fixedTPM(1);
    primary.publicArea.objectAttributes.set_fixedParent(1);
    primary.publicArea.objectAttributes.set_sensitiveDataOrigin(1);
    primary.publicArea.objectAttributes.set_userWithAuth(1);
    primary.publicArea.objectAttributes.set_restricted(1);
    primary.publicArea.objectAttributes.set_decrypt(1);
    Ok(primary)
}

/// Build a TPM2B_PUBLIC template for an ECC signing key (ECDSA).
pub fn semi_tpm_signing_key_template(key_type: PublicKeyType) -> Result<TPM2B_PUBLIC> {

    let (curve, hash_alg) = match key_type {
        PublicKeyType::SECP256R1 => (TPM_ECC_NIST_P256, TPM_ALG_SHA256),
        PublicKeyType::SECP384R1 => (TPM_ECC_NIST_P384, TPM_ALG_SHA384),
        other => bail!("Unsupported signing key type: {other:?}"),
    };

    let mut public = TPM2B_PUBLIC {
        size: 0,
        publicArea: TPMT_PUBLIC {
            type_: TPM_ALG_ECC,
            nameAlg: hash_alg,
            objectAttributes: TPMA_OBJECT {
                _bitfield_align_1: [],
                _bitfield_1: Default::default(),
            },
            authPolicy: empty_digest(),
            parameters: TPMU_PUBLIC_PARMS {
                eccDetail: TPMS_ECC_PARMS {
                    symmetric: TPMT_SYM_DEF_OBJECT {
                        algorithm: TPM_ALG_NULL,
                        keyBits: TPMU_SYM_KEY_BITS { aes: 0 },
                        mode: TPMU_SYM_MODE { aes: TPM_ALG_NULL },
                    },
                    scheme: TPMT_ECC_SCHEME {
                        scheme: TPM_ALG_ECDSA,
                        details: TPMU_SIG_SCHEME {
                            ecdsa: TPMS_SCHEME_SIGHASH { hashAlg: hash_alg },
                        },
                    },
                    curveID: curve,
                    kdf: TPMT_KDF_SCHEME {
                        scheme: TPM_ALG_NULL,
                        details: TPMU_KDF_SCHEME {
                            kdf2: TPMS_SCHEME_KDF2 { hashAlg: TPM_ALG_NULL },
                        },
                    },
                },
            },
            unique: TPMU_PUBLIC_ID {
                ecc: TPMS_ECC_POINT {
                    x: TPM2B_ECC_PARAMETER { size: 0, buffer: [0; 32] },
                    y: TPM2B_ECC_PARAMETER { size: 0, buffer: [0; 32] },
                },
            },
        },
    };

    public.publicArea.objectAttributes.set_fixedTPM(1);
    public.publicArea.objectAttributes.set_fixedParent(1);
    public.publicArea.objectAttributes.set_sensitiveDataOrigin(1);
    public.publicArea.objectAttributes.set_userWithAuth(1);
    public.publicArea.objectAttributes.set_restricted(0);
    public.publicArea.objectAttributes.set_sign(1);
    Ok(public)
}

// ---------------------------------------------------------------------------
// FileDeviceCredential
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize_tuple, Deserialize)]
pub struct FileDeviceCredential {
    pub active: bool,             // Active
    pub protver: ProtocolVersion, // ProtVer
    pub device_info: String,      // DeviceInfo
    pub guid: Guid,               // Guid
    pub rvinfo: RendezvousInfo,   // RVInfo
    pub pubkey_hash: Hash,        // PubKeyHash

    pub key_storage: KeyStorage,
}

impl DeviceCredential for FileDeviceCredential {
    fn is_active(&self) -> bool {
        self.active
    }

    fn protocol_version(&self) -> ProtocolVersion {
        self.protver
    }

    fn verify_hmac(&self, data: &[u8], hmac: &HMac) -> Result<(), Error> {
         if hmac != &self.key_storage.perform_hmac(data, hmac.get_type()).map_err(|e| Error::Hmac(format!("{e:#}")))? {
            Err(Error::IncorrectHash)
        } else {
            Ok(())
        }
    }

    fn device_info(&self) -> &str {
        &self.device_info
    }

    fn device_guid(&self) -> &Guid {
        &self.guid
    }

    fn rendezvous_info(&self) -> &RendezvousInfo {
        &self.rvinfo
    }

    fn manufacturer_pubkey_hash(&self) -> &Hash {
        &self.pubkey_hash
    }

    fn get_signer(
        &self,
    ) -> Result<Box<dyn aws_nitro_enclaves_cose::crypto::SigningPrivateKey>, anyhow::Error> {
        match self.key_storage {
            KeyStorage::Plain { ref private_key, .. } => {
                Ok(Box::new(PKey::private_key_from_der(private_key)?))
            }
            KeyStorage::Tpm {
                ref signing_public,
                ref signing_private,
                ..
            } => {
                log::info!("KeyStorage::Tpm");
                let primary_handle = get_semi_tpm_primary()?;

                let result = (|| -> Result<Box<dyn aws_nitro_enclaves_cose::crypto::SigningPrivateKey>> {
                    // ---- Unmarshal the public/private blobs ----
                    let mut signing_pub = TPM2B_PUBLIC {
                        size: 0,
                        publicArea: unsafe { core::mem::zeroed() },
                    };
                    if signing_public.len() > u16::MAX as usize {
                        bail!("signing_public is unreasonably large ({} bytes)", signing_public.len());
                    }
                    let s = unsafe {
                        TPM2B_PUBLIC_Unmashal(
                            signing_public.as_ptr(),
                            signing_public.len() as u16,
                            &mut signing_pub,
                        )
                    };
                    if s != Status::SUCCESS {
                        bail!("TPM2B_PUBLIC_Unmashal(signing_public) failed: {s:?}");
                    }

                    let mut signing_priv = TPM2B_PRIVATE {
                        size: 0,
                        buffer: [0; 908],
                    };
                    if signing_private.len() > signing_priv.buffer.len() {
                        bail!(
                            "signing_private ({} bytes) exceeds TPM2B_PRIVATE buffer ({})",
                            signing_private.len(),
                            signing_priv.buffer.len()
                        );
                    }
                    let s = unsafe {
                        TPM2B_PRIVATE_Unmashal(
                            signing_private.as_ptr(),
                            signing_private.len() as u16,
                            &mut signing_priv,
                        )
                    };
                    if s != Status::SUCCESS {
                        bail!("TPM2B_PRIVATE_Unmashal(signing_private) failed: {s:?}");
                    }

                    // ---- Validate type/scheme; previously bound `KeyedHash` etc. as variables ----
                    let key_type = signing_pub.publicArea.type_;
                    if  key_type != TPM_ALG_ECC {
                        bail!(
                            "Unsupported signing key type {key_type} (expected TPM_ALG_ECC)",
                        );
                    }
                    let scheme = unsafe { signing_pub.publicArea.parameters.eccDetail.scheme };
                    let scheme_id = scheme.scheme;
                    if scheme.scheme != TPM_ALG_ECDSA {
                        bail!("Signing key has non-ECDSA scheme: {scheme_id}");
                    }
                    let hash_alg = unsafe { scheme.details.ecdsa }.hashAlg;

                    // ---- Load the signing key ----
                    let session = pw_session();
                    let mut signing_handle: TPM_HANDLE = 0;
                    let mut name = TPM2B_NAME { size: 0, name: [0; 66] };
                    let s = unsafe {
                        Tpm2Load(
                            primary_handle,
                            &session,
                            &mut signing_priv,
                            &mut signing_pub,
                            &mut signing_handle,
                            &mut name,
                        )
                    };
                    if s != Status::SUCCESS {
                        bail!("Tpm2Load(signing key) failed: {s:?}");
                    }

                    Ok(Box::new(TpmCoseSigner {
                        primary_handle,
                        signing_handle,
                        signing_public: signing_pub,
                    }) as Box<dyn aws_nitro_enclaves_cose::crypto::SigningPrivateKey>)
                })();

                // If anything between create_primary and the signer construction
                // failed, flush the primary so we don't leak a TPM transient slot.
                if result.is_err() {
                    flush_quietly(primary_handle, "primary_handle (get_signer error path)");
                }
                result
            }
        }
    }
}

struct TpmCoseSigner {
    primary_handle: TPM_HANDLE,
    signing_handle: TPM_HANDLE,
    signing_public: TPM2B_PUBLIC,
}

//Handles are owned by the signer and freed in Drop().
impl Drop for TpmCoseSigner {
    fn drop(&mut self) {
        flush_quietly(self.signing_handle, "signing_handle (Drop)");
        flush_quietly(self.primary_handle, "primary_handle (Drop)");
    }
}

impl TpmCoseSigner {
    fn public_to_parameters(
        public: &TPM2B_PUBLIC,
    ) -> Result<((SignatureAlgorithm, CoseMessageDigest), TPMI_ALG_HASH, usize), CoseError> {
        let key_type = public.publicArea.type_;
        if key_type != TPM_ALG_ECC {
            return Err(CoseError::UnsupportedError(format!(
                "Unsupported signing key type: {key_type}",
            )));
        }
        let scheme = unsafe { public.publicArea.parameters.eccDetail.scheme };
        let curve = unsafe { public.publicArea.parameters.eccDetail.curveID };
        let hash_alg = unsafe { scheme.details.ecdsa }.hashAlg;

        let cose_md = match hash_alg {
            TPM_ALG_SHA256 => CoseMessageDigest::Sha256,
            TPM_ALG_SHA384 => CoseMessageDigest::Sha384,
            TPM_ALG_SHA512 => CoseMessageDigest::Sha512,
            other => {
                return Err(CoseError::UnsupportedError(format!(
                    "Unsupported hashing algorithm: {other:?}"
                )));
            }
        };
        let (sig_alg, expected_hash, key_length) = match curve {
            TPM_ECC_NIST_P256 => (SignatureAlgorithm::ES256, TPM_ALG_SHA256, 32usize),
            TPM_ECC_NIST_P384 => (SignatureAlgorithm::ES384, TPM_ALG_SHA384, 48usize),
            TPM_ECC_NIST_P521 => (SignatureAlgorithm::ES512, TPM_ALG_SHA512, 66usize),
            other => {
                return Err(CoseError::UnsupportedError(format!(
                    "Unsupported ECC curve used: {other:?}"
                )));
            }
        };
        if hash_alg != expected_hash {
            return Err(CoseError::SpecificationError(
                "Invalid hash algorithm".into(),
            ));
        }
        Ok(((sig_alg, cose_md), hash_alg, key_length))
    }
}

impl aws_nitro_enclaves_cose::crypto::SigningPublicKey for TpmCoseSigner {
    fn get_parameters(&self) -> Result<(SignatureAlgorithm, CoseMessageDigest), CoseError> {
        Ok(TpmCoseSigner::public_to_parameters(&self.signing_public)?.0)
    }

    fn verify(&self, _digest: &[u8], _signature: &[u8]) -> Result<bool, CoseError> {
        // In a Device Credential, we don't care about verifying signatures with the TPM
        unimplemented!()
    }
}

fn merge_ec_signature(bytes_r: &[u8], bytes_s: &[u8], key_length: usize) -> Vec<u8> {
    assert!(bytes_r.len() <= key_length);
    assert!(bytes_s.len() <= key_length);

    let mut signature_bytes = vec![0u8; key_length * 2];

    // This is big-endian encoding so padding might be added at the start if the factor is
    // too short.
    let offset_copy = key_length - bytes_r.len();
    signature_bytes[offset_copy..offset_copy + bytes_r.len()].copy_from_slice(bytes_r);

    // This is big-endian encoding so padding might be added at the start if the factor is
    // too short.
    let offset_copy = key_length - bytes_s.len() + key_length;
    signature_bytes[offset_copy..offset_copy + bytes_s.len()].copy_from_slice(bytes_s);

    signature_bytes
}

impl aws_nitro_enclaves_cose::crypto::SigningPrivateKey for TpmCoseSigner {
    fn sign(&self, digest: &[u8]) -> Result<Vec<u8>, CoseError> {
        let key_length = Self::public_to_parameters(&self.signing_public)?.2;
        let validation = TPMT_TK_HASHCHECK {
            tag: TPM_ST_HASHCHECK,
            hierarchy: TPM_RH_NULL,
            digest: empty_digest(),
        };

        // ---- Build the digest input ----
        if digest.len() > 64 {
            return Err(CoseError::UnsupportedError(
                "digest length exceeds TPM2B_DIGEST buffer length".to_string(),
            ));
        }
        let mut data = TPM2B_DIGEST {
            size: digest.len() as u16,
            buffer: [0u8; 64],
        };
        data.buffer[..digest.len()].copy_from_slice(digest);

        let session = pw_session();
        let in_scheme = TPMT_SIG_SCHEME {
            scheme: TPM_ALG_NULL,
            details: TPMU_SIG_SCHEME {
                any: TPMS_SCHEME_SIGHASH { hashAlg: TPM_ALG_NULL },
            },
        };

        let mut signature = TPMT_SIGNATURE {
            sigAlg: TPM_ALG_NULL,
            signature: TPMU_SIGNATURE {
                ecdsa: TPMS_SIGNATURE_ECDSA {
                    hash: TPM_ALG_NULL,
                    signatureR: TPM2B_ECC_PARAMETER { size: 0, buffer: [0; 32] },
                    signatureS: TPM2B_ECC_PARAMETER { size: 0, buffer: [0; 32] },
                },
            },
        };

        let sign_status = unsafe {
            Tpm2Sign(
                self.signing_handle,
                &session,
                &data,           // *const TPM2B_DIGEST
                &in_scheme,      // *const TPMT_SIG_SCHEME
                &validation,     // *const TPMT_TK_HASHCHECK
                &mut signature,  // *mut   TPMT_SIGNATURE
            )
        };
        if sign_status != Status::SUCCESS {
            return Err(CoseError::UnsupportedError(format!(
                "Tpm2Sign failed: {sign_status:?}"
            )));
        }

        let (r_slice, s_slice) = unsafe {
            let r = signature.signature.ecdsa.signatureR;
            let s = signature.signature.ecdsa.signatureS; 

            let r_size = r.size as usize;
            let s_size = s.size as usize;

            // r.buffer / s.buffer now live in aligned locals, so .len() and slicing are fine.
            if r_size > r.buffer.len() || s_size > s.buffer.len() {
                return Err(CoseError::UnsupportedError(
                    "TPM returned ECDSA component larger than its buffer".to_string(),
                ));
            }
            if r_size > key_length || s_size > key_length {
                return Err(CoseError::UnsupportedError(format!(
                    "TPM returned ECDSA component ({r_size}/{s_size} B) larger than \
                     curve key length ({key_length} B)"
                )));
            }

            (r.buffer[..r_size].to_vec(), s.buffer[..s_size].to_vec())
        };

        Ok(merge_ec_signature(&r_slice, &s_slice, key_length))
    }
}
