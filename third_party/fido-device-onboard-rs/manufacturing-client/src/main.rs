#![no_main]
#![no_std]

//! NOTE: This UEFI port intentionally uses SHA-256 / ECDH-256 / HmacSha256
//! where upstream (fdo-rs/fido-device-onboard-rs v0.5.5) uses SHA-384 /
//! ECDH-384 / HmacSha384. If you want full upstream parity, swap each
//! marked `// ALG-DOWNGRADE` site to the SHA-384 variant.
//!
//! # Cargo features
//!
//!   insecure_diun (default during bring-up) enables the
//!   [`DiunPublicKeyVerificationMode::Insecure`], which accepts ANY
//!   well-formed certificate chain from the manufacturing server. Suitable
//!   for **dev / lab use only**. See TODOs in
//!   [`select_diun_pub_key_verification`]) so this arm is removed from the
//!   binary entirely.
//!
//! When `insecure_diun` is disabled the build fails with `compile_error!`
//! until one of the secure modes (`Hash` or `Certs`) is wired up.

extern crate alloc;

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{
    ffi::c_int,
    ptr::{self, NonNull},
    str::FromStr,
};

use anyhow::{anyhow, bail, Context, Result};
use log::info;

use uefi::{
    boot,
    prelude::*,
    proto::tcg::tpm2_x64_bindings::*,
    runtime,
    table, Char16,
};
use uefi_raw::Status;

use fdo_data_formats::{
    constants::{HashType, HeaderKeys, KeyStorageType, MfgStringType, PublicKeyType},
    devicecredential::{file::KeyStorage, FileDeviceCredential},
    enhanced_types::X5Bag,
    messages,
    publickey::PublicKey,
    types::{
        CborSimpleType, CipherSuite, Guid, HMac, Hash, KexSuite, KeyDeriveSide, KeyExchange, Nonce,
        RendezvousInfo,
    },
    ProtocolVersion, Serializable,
};
use fdo_http_wrapper::{
    client::{RequestResult, ServiceClient},
    EncryptionKeys,
};
use openssl::{
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
};

use fdo_util::{device_credential_locations, device_identification};
#[cfg(not(uefi_filesystem))]
use fdo_util::device_credential_locations::{
    ONBOARD_DEVINFO_GUID, ONBOARD_DEVINFO_VAR, ONBOARD_DEVINFO_VARATTR,
};
// =============================================================================
// EDK II FFI helpers
// =============================================================================

extern "C" {
    pub fn BaseRngLibConstructor() -> Status;
    pub fn UefiBootServicesTableLibConstructor(
        ImageHandle: Handle,
        SystemTable: *mut uefi_raw::table::system::SystemTable,
    ) -> Status;

    pub fn UefiRuntimeServicesTableLibConstructor(
        ImageHandle: Handle,
        SystemTable: *mut uefi_raw::table::system::SystemTable,
    ) -> Status;

    pub fn OpensslLibConstructor() -> Status;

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
    pub fn Tpm2Create(
        ParentHandle: TPMI_DH_OBJECT,
        AuthSession: *const TPMS_AUTH_COMMAND,
        InSensitive: *const TPM2B_SENSITIVE_CREATE,
        InPublic: *const TPM2B_PUBLIC,
        OutsideInfo: *const TPM2B_DATA,
        CreationPCR: *const TPML_PCR_SELECTION,
        OutPrivate: *mut TPM2B_PRIVATE,
        OutPublic: *mut TPM2B_PUBLIC,
        CreationData: *mut TPM2B_CREATION_DATA,
        CreationHash: *mut TPM2B_DIGEST,
        CreationTicket: *mut TPMT_TK_CREATION,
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
    pub fn TPM2B_PUBLIC_Mashal(
        InPublic: *const TPM2B_PUBLIC,
        Buffer: *mut u8,
        BufferSize: u16,
    ) -> Status;
    pub fn TPM2B_PRIVATE_Mashal(
        PrivateInfo: *const TPM2B_PRIVATE,
        Buffer: *mut u8,
        BufferSize: u16,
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

// =============================================================================
// Constants
// =============================================================================


#[cfg(uefi_filesystem)]
const DEVICE_CREDENTIAL_FILESYSTEM_PATH: &str = "\\fdo_config\\device-credentials";
const MANUFACTURING_SERVER_URL: &str = "http://invalid.mfg.server.com";

// =============================================================================
// TPM helpers
// =============================================================================

#[inline]
fn empty_digest() -> TPM2B_DIGEST {
    TPM2B_DIGEST { size: 0, buffer: [0; 64] }
}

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

#[inline]
fn empty_creation_data() -> TPM2B_CREATION_DATA {
    TPM2B_CREATION_DATA {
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
    }
}

#[inline]
fn flush_quietly(handle: TPMI_DH_CONTEXT, what: &str) {
    let s = unsafe { Tpm2FlushContext(handle) };
    if s != Status::SUCCESS {
        log::warn!("Tpm2FlushContext({what}) failed: {s:?}");
    }
}

/// Copy a `Copy` field out of a `#[repr(C, packed)]` struct into an aligned
/// local.
#[inline]
fn read_packed<T: Copy>(p: T) -> T {
    p
}

// =============================================================================
// DIUN public-key verification policy
// =============================================================================

/// Trust policy used to validate the manufacturer's DIUN certificate chain
/// (`CUPHOwnerPubKey` chain returned in the DIUN `Accept` token).
///
/// All three variants flow through the same `X5Chain::verify()` walker in
/// `data-formats/src/publickey.rs`; the only thing that differs is which
/// certificate is accepted as a trusted root.
///
/// | Variant         | Material the device must already hold | Accepted root                          |
/// | --------------- | -------------------------------------- | -------------------------------------- |
/// | `Hash(Hash)`    | One pinned cert digest (SHA-256/384)   | Cert in chain whose DER digest matches |
/// | `Certs(X5Bag)`  | Bundle of trusted root X.509 certs     | Cert in chain present in the bag       |
/// | `Insecure`      | Nothing                                | Any cert (no root check at all)        |
///
/// ## Wiring status in this UEFI port
///
///   Insecure: wired (gated behind the `insecure_diun` Cargo feature so
///   it cannot be linked into a production build).
///   Hash(Hash): **TODO**: should be supported later in the UEFI FDO
///   clients (manufacturing-client AND client-linuxapp's UEFI sibling).
///   Certs(X5Bag):  **TODO**: should be supported later in the UEFI FDO
///   clients. Parse a PEM/DER bundle of trusted roots (linked into the
///   EFI image or read from a signed location on the EFI System
///   Partition) into an `X5Bag` and use that. This is the mode that
///   supports cert rotation under a fixed root.
#[derive(Debug, Clone)]
enum DiunPublicKeyVerificationMode {
    /// Pin against a single cert digest. See struct-level docs.
    Hash(Hash),
    /// Trust any cert in the supplied bag of root certs. See struct-level docs.
    Certs(X5Bag),
    /// Accept ANY chain. **Dev / lab only.
    Insecure,
}

/// Selects the DIUN verification policy at compile time.
fn select_diun_pub_key_verification() -> Result<DiunPublicKeyVerificationMode> {
    // -- Insecure (dev / lab) -------------------------------------------------
    #[cfg(insecure_diun)]                      
    {
        log::warn!(
            "DIUN public-key verification: INSECURE mode is enabled \
             (built with `--cfg insecure_diun` in .cargo/config.toml). \
             Do NOT ship this binary to production hardware."
        );
        return Ok(DiunPublicKeyVerificationMode::Insecure);
    }

    // -- Production: SHA-256/384 hash pin -------------------------------------
    #[cfg(all(not(insecure_diun), diun_hash_pin))]
    {
        // TODO(SECURE-DIUN/Hash):
        // return Ok(DiunPublicKeyVerificationMode::Hash(pinned));
        compile_error!(
            "`diun_hash_pin` cfg is set but the pin source is not yet \
             implemented. See TODO(SECURE-DIUN/Hash) in \
             select_diun_pub_key_verification()."
        );
    }

    // -- Production: trusted root cert bundle ---------------------------------
    #[cfg(all(not(insecure_diun), diun_root_certs))]
    {
        // TODO(SECURE-DIUN/Certs): parse a bundled PEM/DER trust store into
        //                          an X5Bag, then:
        // return Ok(DiunPublicKeyVerificationMode::Certs(bag));
        compile_error!(
            "`diun_root_certs` cfg is set but the bundle loader is not yet \
             implemented. See TODO(SECURE-DIUN/Certs) in \
             select_diun_pub_key_verification()."
        );
    }

    // -- Nothing selected -----------------------------------------------------
    #[cfg(not(any(insecure_diun, diun_hash_pin, diun_root_certs)))]
    {
        compile_error!(
            "fdo-manufacturing-client built without any DIUN public-key \
             verification mode. Set exactly one of \
             `--cfg insecure_diun` (dev only), `--cfg diun_hash_pin`, \
             or `--cfg diun_root_certs` in .cargo/config.toml."
        );
    }
}

// =============================================================================
// DIUN
// =============================================================================

fn perform_diun(
    client: &mut ServiceClient,
    pub_key_verification: DiunPublicKeyVerificationMode,
) -> Result<(KeyReference, MfgStringType)> {
    info!("Performing DIUN");

    let nonce_diun_1 = Nonce::new().map_err(|e| anyhow!("Error generating diun_nonce_1: {e:?}"))?;
    // ALG-DOWNGRADE (vs upstream Ecdh384)
    let kexsuite = KexSuite::Ecdh256;
    let ciphersuite = CipherSuite::A256Gcm;
    let key_exchange =
        KeyExchange::new(kexsuite).map_err(|e| anyhow!("Error initializing key exchange: {e:?}"))?;

    let accept: RequestResult<messages::v11::diun::Accept> = client.send_request(
        messages::v11::diun::Connect::new(
            nonce_diun_1.clone(),
            kexsuite,
            ciphersuite,
            key_exchange
                .get_public()
                .map_err(|e| anyhow!("Error serializing public key exchange bit: {e:?}"))?,
        ),
        None,
    );
    let accept = accept
        .map_err(|e| anyhow!("Error sending Connect: {e:?}"))?
        .into_token();
    log::debug!("DIUN Accept token: {accept:?}");

    let diun_pubchain = accept
        .get_unprotected_value::<PublicKey>(HeaderKeys::CUPHOwnerPubKey)
        .map_err(|e| anyhow!("Error getting diun_pubkey: {e:?}"))?
        .context("No DIUN public key provided")?;
    log::debug!("Validating DIUN public chain: {diun_pubchain:?}");
    let diun_pubchain = diun_pubchain
        .chain()
        .context("Error getting diun_pubkey: no chain")?;

    let non_interoperable_kdf_required = client
        .non_interoperable_kdf_required()
        .ok_or_else(|| anyhow!("Error getting non-interoperable KDF requirement"))?;

    let diun_pubkey = match pub_key_verification {
        // TODO(SECURE-DIUN): both arms below are the production-grade modes
        // the UEFI FDO clients should use eventually. They are reachable
        // today but unreachable in default-feature builds because
        // select_diun_pub_key_verification() always returns Insecure.
        DiunPublicKeyVerificationMode::Hash(hash) => diun_pubchain.verify_from_digest(&hash),
        DiunPublicKeyVerificationMode::Certs(bag) => diun_pubchain.verify_from_x5bag(&bag),

        #[cfg(insecure_diun)]
        DiunPublicKeyVerificationMode::Insecure => {
            diun_pubchain.insecure_verify_without_root_verification()
        }
    }
    .map_err(|e| anyhow!("Error getting DIUN leaf key: {e:?}"))?;
    log::debug!("DIUN public key: {diun_pubkey:?}");
    let diun_pubkey = diun_pubkey
        .public_key()
        .context("Error getting DIUN public key")?;

    let nonce_diun_1_from_server: Nonce = accept
        .get_protected_value(HeaderKeys::CUPHNonce, &diun_pubkey)
        .map_err(|e| anyhow!("Error getting nonce from reply: {e:?}"))?
        .context("No nonce provided by server")?;
    if nonce_diun_1 != nonce_diun_1_from_server {
        bail!("Nonce from server did not match challenge");
    }

    let accept_payload: messages::v11::diun::AcceptPayload = accept
        .get_payload(&diun_pubkey)
        .map_err(|e| anyhow!("Error parsing Accept payload: {e:?}"))?;
    log::debug!("Accept payload: {accept_payload:?}");

    let new_keys = key_exchange
        .derive_key(
            KeyDeriveSide::Device,
            ciphersuite,
            accept_payload.key_exchange(),
            non_interoperable_kdf_required,
        )
        .map_err(|e| anyhow!("Error performing key derivation: {e:?}"))?;
    let new_keys = EncryptionKeys::from_derived(ciphersuite, new_keys);

    let key_parameters: RequestResult<messages::v11::diun::ProvideKeyParameters> = client
        .send_request(
            messages::v11::diun::RequestKeyParameters::new(None),
            Some(new_keys),
        );
    let key_parameters =
        key_parameters.map_err(|e| anyhow!("Error requesting key parameters: {e:?}"))?;
    log::debug!("Key parameters: {key_parameters:?}");

    let key_ref = KeyReference::get_new_key(
        *key_parameters.key_type(),
        key_parameters.key_storage_types_allowed(),
    )
    .context("Error getting new key")?;

    // ProvideKey ? Done
    let done: RequestResult<messages::v11::diun::Done> = client.send_request(
        messages::v11::diun::ProvideKey::new(
            key_ref
                .get_public_key_as_der()
                .context("Error getting public key from key reference")?,
            key_ref.get_public_key_storage_type(),
        ),
        None,
    );
    let done = done.map_err(|e| anyhow!("Error sending ProvideKey: {e:?}"))?;

    Ok((key_ref, done.mfg_string_type()))
}

// =============================================================================
// DI
// =============================================================================

fn perform_di(
    client: &mut ServiceClient,
    mut key_reference: KeyReference,
    mfg_string_type: MfgStringType,
    iface: Option<String>,
) -> Result<()> {
    let mfg_info = get_mfg_info(mfg_string_type, iface).context("Error building MFG string")?;

    let set_credentials: RequestResult<messages::v11::di::SetCredentials> = client.send_request(
        messages::v11::di::AppStart::new(mfg_info)
            .map_err(|e| anyhow!("AppStart::new failed: {e:?}"))?,
        None,
    );
    let set_credentials = set_credentials.map_err(|e| anyhow!("Error sending AppStart: {e:?}"))?;
    let ov_header = set_credentials.into_ov_header();

    let ov_header_buf = ov_header
        .serialize_data()
        .map_err(|e| anyhow!("Error serializing Ownership Voucher header: {e:?}"))?;
    let ov_header_hmac = key_reference
        .perform_hmac(&ov_header_buf)
        .context("Error computing HMac over Ownership Voucher Header")?;

    // ALG-DOWNGRADE (vs upstream Sha384)
    let manufacturer_public_key_hash = ov_header
        .manufacturer_public_key_hash(HashType::Sha256)
        .map_err(|e| anyhow!("Error getting manufacturer public key hash: {e:?}"))?;

    key_reference
        .save_to_credential(
            ov_header.device_info().to_string(),
            ov_header.guid().clone(),
            ov_header.rendezvous_info().clone(),
            manufacturer_public_key_hash,
        )
        .context("Error saving key reference to credential")?;

    let done: RequestResult<messages::v11::di::Done> =
        client.send_request(messages::v11::di::SetHMAC::new(ov_header_hmac), None);
    done.map_err(|e| anyhow!("Error sending SetHmac: {e:?}"))?;
    info!("perform_di done");

    Ok(())
}

// =============================================================================
// efi_main
// =============================================================================

#[entry]
fn efi_main() -> Status {
    if uefi::helpers::init().is_err() {
        return Status::ABORTED;
    }
    match real_main() {
        Ok(()) => Status::SUCCESS,
        Err(e) => {
            log::error!("manufacturing-client failed: {e:#}");
            Status::ABORTED
        }
    }
}

fn real_main() -> Result<()> {
    let st = table::system_table_raw().context("Failed to get system table")?;
    let imagehdl = boot::image_handle();

    unsafe {
        //Set gImageHandle, gBS, gST that used by EDK II library.
        let s = UefiBootServicesTableLibConstructor(imagehdl, st.as_ptr());
        if s != Status::SUCCESS {
            bail!("UefiBootServicesTableLibConstructor failed: {s:?}");
        }
        // Sets gRT for EDK II libraries.
        let s = UefiRuntimeServicesTableLibConstructor(imagehdl, st.as_ptr());
        if s != Status::SUCCESS {
            bail!("UefiRuntimeServicesTableLibConstructor failed: {s:?}");
        }
        let s = OpensslLibConstructor();
        if s != Status::SUCCESS {
            bail!("OpensslLibConstructor failed: {s:?}");
        }
    }
    let st = unsafe { st.as_ref() };
    let _bt = NonNull::new(st.boot_services).context("boot services are not active")?;
    let _vendor: *const Char16 = st.firmware_vendor.cast();

    let s = unsafe { BaseRngLibConstructor() };
    if s != Status::SUCCESS {
        bail!("BaseRngLibConstructor failed: {s:?}");
    }

    // Compile-time selection driven by the `uefi_filesystem` cfg flag
    // (declared in `.cargo/config.toml` via `--check-cfg cfg(uefi_filesystem)`
    // and toggled with `--cfg uefi_filesystem`).
    #[cfg(uefi_filesystem)]
    {
        let _ = uefi::fs::helper::create_dir("\\fdo_config");
        info!("uefi_filesystem is enabled.");
    }
    #[cfg(not(uefi_filesystem))]
    {
        info!("uefi_filesystem is disabled.");
    }

    match device_credential_locations::find() {
        None => {
            info!("No usable device credential located, performing Device Onboarding");
        }
        Some(Err(e)) => {
            return Err(e).context("Error opening device credential");
        }
        Some(Ok(dc)) => {
            info!("Found device credential at {dc:?}");
            let dc = dc.read().context("Error reading device credential")?;
            log::trace!("Device credential: {dc:?}");
            if dc.is_active() {
                info!("Device credential already active");
                return Ok(());
            }
        }
    }

    // -------- DIUN + DI ----------------------------------------------------
    let url = MANUFACTURING_SERVER_URL.to_string();
    let mut client = ServiceClient::new(ProtocolVersion::Version1_1, &url);

    // Compile-time-selected DIUN trust policy. See
    // `select_diun_pub_key_verification` and the doc-comment on
    // `DiunPublicKeyVerificationMode` for the security implications and
    // for the TODO on wiring up Hash(Hash) / Certs(X5Bag) for production.
    let diun_pub_key_verification = select_diun_pub_key_verification()
        .context("Selecting DIUN public-key verification mode")?;
    let iface: Option<String> = None;

    let (keyref, mfg_string_type) = perform_diun(&mut client, diun_pub_key_verification)
        .context("Error performing DIUN")?;

    log::debug!(
        "Performing Device Initialization with key reference {keyref:?} and MFG String Type {mfg_string_type:?}",
    );

    log::debug!(
        "Performing Device Initialization");
    perform_di(&mut client, keyref, mfg_string_type, iface).context("Error performing DI")?;
    Ok(())
}

// =============================================================================
// MFG info
// =============================================================================
//
// Today both arms return hard-coded placeholders ("0000001" and
// "00:aa:bb:cc:dd:ee"). That's only safe in a lab against a server that
// doesn't care about uniqueness; on real hardware the manufacturer's
// inventory will reject duplicate identifiers. The real values must be
// pulled from UEFI services. See the per-arm TODOs below.
fn get_mfg_info(mfg_string_type: MfgStringType, iface: Option<String>) -> Result<CborSimpleType> {
    log::debug!("mfg_string_type '{mfg_string_type:?}' requested");

    let mfg_iden = match mfg_string_type {
        // ---------------------------------------------------------------
        // TODO(UEFI-MFG-INFO/SERIAL): replace this placeholder with the
        // platform's real serial number, read from UEFI.
        MfgStringType::SerialNumber => String::from("0000001"),
        // ---------------------------------------------------------------
        // TODO(UEFI-MFG-INFO/MAC): replace this placeholder with the
        // MAC of the chosen interface, read from UEFI networking
        // protocols.
        //
        MfgStringType::MACAddress => {
            let _given_iface = iface.context("No iface provided")?;
            String::from("00:aa:bb:cc:dd:ee")
        }
        other => bail!("Unsupported MFG string type {other:?} requested"),
    };

    device_identification::check_device_identifier(&mfg_iden)?;
    Ok(CborSimpleType::Text(mfg_iden))
}

#[derive(Debug)]
enum KeyReference {
    FileSystem {
        sign_key: PKey<Private>,
        hmac_key: Vec<u8>,
    },
    SemiTpm {
        primary_handle: TPM_HANDLE,

        // KeyStorage data
        signing_public: Vec<u8>,
        signing_private: Vec<u8>,
        hmac_public: Vec<u8>,
        hmac_private: Vec<u8>,
    },
}

impl Drop for KeyReference {
    fn drop(&mut self) {
        if let KeyReference::SemiTpm { primary_handle, .. } = self {
            if *primary_handle != 0 {
                flush_quietly(*primary_handle, "primary_handle (Drop)");
                *primary_handle = 0;
            }
        }
    }
}

impl KeyReference {
    fn get_new_key_filesystem(keytype: PublicKeyType) -> Result<Self> {
        let mut hmac_key_buf = [0u8; 32];
        openssl::rand::rand_bytes(&mut hmac_key_buf).context("Error creating random HMAC key")?;

        match keytype {
            PublicKeyType::SECP256R1 | PublicKeyType::SECP384R1 => {
                let curve_name = match keytype {
                    PublicKeyType::SECP256R1 => Nid::X9_62_PRIME256V1,
                    PublicKeyType::SECP384R1 => Nid::SECP384R1,
                    // This is already filtered above
                    _ => unreachable!(),
                };
                let group =
                    EcGroup::from_curve_name(curve_name).context("Error getting curve group")?;
                let sign_key =
                    PKey::from_ec_key(EcKey::generate(&group).context("Error generating EC key")?)
                        .context("Error creating EC key")?;
                Ok(KeyReference::FileSystem {
                    sign_key,
                    hmac_key: hmac_key_buf.to_vec(),
                })
            }
            other => bail!("Key type not supported: {other:?}"),
        }
    }

    fn get_new_key_tpm(keytype: PublicKeyType) -> Result<Self> {
        let primary_template = fdo_data_formats::devicecredential::file::semi_tpm_primary_key_template()
            .map_err(|e| anyhow!("Error creating TPM Primary Key template: {e:?}"))?;
        let signing_template = fdo_data_formats::devicecredential::file::semi_tpm_signing_key_template(keytype)
            .context("Error creating TPM Signing key template")?;
        let hmac_template =
            fdo_data_formats::devicecredential::file::semi_tpm_hmac_key_template(keytype)
                .context("Error creating TPM HMAC key template")?;

        let session = pw_session();
        let in_sensitive = TPM2B_SENSITIVE_CREATE {
            size: 4,
            sensitive: TPMS_SENSITIVE_CREATE {
                userAuth: TPM2B_AUTH { size: 0, buffer: [0; 64] },
                data: TPM2B_SENSITIVE_DATA { size: 0, buffer: [0; 128] },
            },
        };
        let outside_info = TPM2B_DATA { size: 0, buffer: [0; 66] };
        let creation_pcr = empty_pcr_selection();
        let mut primary_handle: TPM_HANDLE = 0;
        let mut out_public_primary = TPM2B_PUBLIC {
            size: 0,
            publicArea: unsafe { core::mem::zeroed() },
        };
        let mut creation_data = empty_creation_data();
        let mut creation_hash = empty_digest();
        let mut creation_ticket = TPMT_TK_CREATION {
            tag: 0,
            hierarchy: 0,
            digest: empty_digest(),
        };
        let mut name = TPM2B_NAME { size: 0, name: [0; 66] };

        let s = unsafe {
            Tpm2CreatePrimary(
                TPM_RH_OWNER,
                &session,
                &in_sensitive,
                &primary_template,
                &outside_info,
                &creation_pcr,
                &mut primary_handle,
                &mut out_public_primary,
                &mut creation_data,
                &mut creation_hash,
                &mut creation_ticket,
                &mut name,
            )
        };
        if s != Status::SUCCESS {
            bail!("Tpm2CreatePrimary failed: {s:?}");
        }

        let result: Result<Self> = (|| {
            let mut out_priv_sig = TPM2B_PRIVATE { size: 0, buffer: [0; 908] };
            let mut out_pub_sig = TPM2B_PUBLIC {
                size: 0,
                publicArea: unsafe { core::mem::zeroed() },
            };
            let mut cd_sig = empty_creation_data();
            let mut ch_sig = empty_digest();
            let mut ct_sig = TPMT_TK_CREATION {
                tag: 0,
                hierarchy: 0,
                digest: empty_digest(),
            };
            let s = unsafe {
                Tpm2Create(
                    primary_handle,
                    &session,
                    &in_sensitive,
                    &signing_template,
                    &outside_info,
                    &creation_pcr,
                    &mut out_priv_sig,
                    &mut out_pub_sig,
                    &mut cd_sig,
                    &mut ch_sig,
                    &mut ct_sig,
                )
            };
            if s != Status::SUCCESS {
                bail!("Tpm2Create(signing key) failed: {s:?}");
            }

            let mut out_priv_hmac = TPM2B_PRIVATE { size: 0, buffer: [0; 908] };
            let mut out_pub_hmac = TPM2B_PUBLIC {
                size: 0,
                publicArea: unsafe { core::mem::zeroed() },
            };
            let mut cd_hmac = empty_creation_data();
            let mut ch_hmac = empty_digest();
            let mut ct_hmac = TPMT_TK_CREATION {
                tag: 0,
                hierarchy: 0,
                digest: empty_digest(),
            };
            let s = unsafe {
                Tpm2Create(
                    primary_handle,
                    &session,
                    &in_sensitive,
                    &hmac_template,
                    &outside_info,
                    &creation_pcr,
                    &mut out_priv_hmac,
                    &mut out_pub_hmac,
                    &mut cd_hmac,
                    &mut ch_hmac,
                    &mut ct_hmac,
                )
            };
            if s != Status::SUCCESS {
                bail!("Tpm2Create(HMAC key) failed: {s:?}");
            }

            let sig_pub_bytes  = marshal_public(&out_pub_sig).context("marshal signing public")?;
            let sig_priv_bytes = marshal_private(&out_priv_sig).context("marshal signing private")?;
            let hmac_pub_bytes = marshal_public(&out_pub_hmac).context("marshal hmac public")?;
            let hmac_priv_bytes = marshal_private(&out_priv_hmac).context("marshal hmac private")?;

            Ok(Self::SemiTpm {
                primary_handle,
                signing_public: sig_pub_bytes,
                signing_private: sig_priv_bytes,
                hmac_public: hmac_pub_bytes,
                hmac_private: hmac_priv_bytes,
            })
        })();

        if result.is_err() {
            flush_quietly(primary_handle, "primary_handle (get_new_key_tpm error)");
        }
        result
    }

    fn get_new_key(
        keytype: PublicKeyType,
        allowed_storage_types: Option<&[KeyStorageType]>,
    ) -> Result<Self> {
        #[cfg(uefi_filesystem)]
        let default_types: &[KeyStorageType] = &[KeyStorageType::FileSystem];
        #[cfg(not(uefi_filesystem))]
        let default_types: &[KeyStorageType] = &[KeyStorageType::Tpm];

        // Intersect server policy with what this build supports.
        // - If the server didn't specify, fall back to `default_types`.
        // - If the server did specify, keep only the entries that are also in
        //   `default_types`, so the local cfg is authoritative about which
        //   backend(s) this binary will actually use.
        let allowed_owned: Vec<KeyStorageType> = match allowed_storage_types {
            Some([]) => bail!("No key storage types allowed"),
            Some(server) => server
                .iter()
                .copied()
                .filter(|t| default_types.contains(t))
                .collect(),
            None => default_types.to_vec(),
        };

        if allowed_owned.is_empty() {
            bail!(
                "Server-allowed storage {:?} not supported by this build (supports {:?})",
                allowed_storage_types,
                default_types,
            );
        }

        let allowed: &[KeyStorageType] = &allowed_owned;
        for key_storage_type in allowed {
            match *key_storage_type {
                KeyStorageType::Tpm => {
                    info!("get_new_key(): trying KeyStorageType::Tpm");
                    match KeyReference::get_new_key_tpm(keytype) {
                        Ok(keyref) => return Ok(keyref),
                        Err(e) => {
                            log::debug!("Error getting new key from TPM: {e:?}");
                            continue;
                        }
                    }
                }
                KeyStorageType::FileSystem => {
                    info!("get_new_key(): trying KeyStorageType::FileSystem");
                    match KeyReference::get_new_key_filesystem(keytype) {
                        Ok(keyref) => return Ok(keyref),
                        Err(e) => {
                            log::debug!("Error creating new filesystem key: {e}");
                            continue;
                        }
                    }
                }
                other => {
                    log::debug!("Ignoring unsupported storage type: {other:?}");
                }
            }
        }
        bail!("No usable key stotypes found, allowed: {allowed:?}");
    }

    fn get_public_key_as_der(&self) -> Result<Vec<u8>> {
        match self {
            KeyReference::FileSystem { sign_key, .. } => sign_key
                .public_key_to_der()
                .context("Error serializing public key"),
            KeyReference::SemiTpm { signing_public, .. } => {
                let mut signing_pub = TPM2B_PUBLIC {
                    size: 0,
                    publicArea: unsafe { core::mem::zeroed() },
                };
                if signing_public.len() > u16::MAX as usize {
                    bail!("signing_public too large ({} bytes)", signing_public.len());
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

                let pub_area = read_packed(signing_pub.publicArea);
                let key_type = read_packed(pub_area.type_);
                match key_type {
                    TPM_ALG_RSA => {
                        let rsa_params = unsafe { read_packed(pub_area.parameters.rsaDetail) };
                        let rsa_unique = unsafe { read_packed(pub_area.unique.rsa) };
                        let exponent = BigNum::from_u32(rsa_params.exponent)
                            .context("Error converting exponent to BigNum")?;
                        let modulus = BigNum::from_slice(&rsa_unique.buffer[..rsa_unique.size as usize])
                            .context("Error converting modulus to BigNum")?;
                        Rsa::from_public_components(modulus, exponent)
                            .context("Error creating RSA key")?
                            .public_key_to_der()
                            .context("Error serializing public key")
                    }
                    TPM_ALG_ECC => {
                        let ecc_params = unsafe { read_packed(pub_area.parameters.eccDetail) };
                        let ecc_unique = unsafe { read_packed(pub_area.unique.ecc) };
                        let curve = match ecc_params.curveID {
                            TPM_ECC_NIST_P192 => Nid::X9_62_PRIME192V1,
                            TPM_ECC_NIST_P224 => Nid::SECP224R1,
                            TPM_ECC_NIST_P256 => Nid::X9_62_PRIME256V1,
                            TPM_ECC_NIST_P384 => Nid::SECP384R1,
                            TPM_ECC_NIST_P521 => Nid::SECP521R1,
                            other => bail!("Unsupported ECC curve: {other:#06x}"),
                        };
                        let group =
                            EcGroup::from_curve_name(curve).context("Error creating EC group")?;
                        let x = BigNum::from_slice(&ecc_unique.x.buffer[..ecc_unique.x.size as usize])
                            .context("Error converting X coordinate to BigNum")?;
                        let y = BigNum::from_slice(&ecc_unique.y.buffer[..ecc_unique.y.size as usize])
                            .context("Error converting Y coordinate to BigNum")?;
                        EcKey::from_public_key_affine_coordinates(&group, &x, &y)
                            .context("Error creating EC key")?
                            .public_key_to_der()
                            .context("Error serializing public key")
                    }
                    other => bail!("Unsupported signing key type {other:#06x}"),
                }
            }
        }
    }

    fn get_public_key_storage_type(&self) -> KeyStorageType {
        match self {
            KeyReference::FileSystem { .. } => KeyStorageType::FileSystem,
            KeyReference::SemiTpm { .. } => KeyStorageType::Tpm,
        }
    }

    fn save_to_credential(
        self,
        device_info: String,
        guid: Guid,
        rvinfo: RendezvousInfo,
        manufacturer_public_key_hash: Hash,
    ) -> Result<()> {
        let cred_bytes = match &self {
            KeyReference::FileSystem { sign_key, hmac_key } => {
                let private_key = sign_key
                    .private_key_to_der()
                    .context("Error serializing private sign key")?;
                let cred = FileDeviceCredential {
                    active: true,
                    protver: ProtocolVersion::Version1_1,
                    device_info,
                    guid,
                    rvinfo,
                    pubkey_hash: manufacturer_public_key_hash,
                    key_storage: KeyStorage::Plain {
                        hmac_secret: hmac_key.clone(),
                        private_key,
                    },
                };
                cred.serialize_data()
                    .map_err(|e| anyhow!("Error serializing device credential: {e:?}"))?
            }
            KeyReference::SemiTpm {
                signing_public,
                signing_private,
                hmac_public,
                hmac_private,
                ..
            } => {
                let cred = FileDeviceCredential {
                    active: true,
                    protver: ProtocolVersion::Version1_1,
                    device_info,
                    guid,
                    rvinfo,
                    pubkey_hash: manufacturer_public_key_hash,
                    key_storage: KeyStorage::Tpm {
                        signing_public: signing_public.clone(),
                        signing_private: signing_private.clone(),
                        hmac_public: hmac_public.clone(),
                        hmac_private: hmac_private.clone(),
                    },
                };
                cred.serialize_data()
                    .map_err(|e| anyhow!("Error serializing device credential: {e:?}"))?
            }
        };

        #[cfg(uefi_filesystem)]
        {
            uefi::fs::helper::write(DEVICE_CREDENTIAL_FILESYSTEM_PATH, cred_bytes)
                .map_err(|e| anyhow!("Error writing device credential: {e:?}"))?;
        }
        #[cfg(not(uefi_filesystem))]
        {
            runtime::set_variable(
                ONBOARD_DEVINFO_VAR,
                ONBOARD_DEVINFO_GUID,
                ONBOARD_DEVINFO_VARATTR,
                cred_bytes.as_slice(),
            )
            .map_err(|e| anyhow!("Failed to set OnboardDevInfo variable: {e:?}"))?;
        }
        Ok(())
    }

    fn perform_hmac(&mut self, data: &[u8]) -> Result<HMac> {
        match self {
            KeyReference::FileSystem { hmac_key, .. } => {
                let key = PKey::hmac(hmac_key.as_slice()).context("Error creating HMAC key")?;
                // ALG-DOWNGRADE (vs upstream sha384 / HmacSha384)
                let mut signer = Signer::new(MessageDigest::sha256(), &key)
                    .context("Error creating hmac signer")?;
                signer.update(data).context("Error feeding hmac data")?;
                let hmac = signer.sign_to_vec().context("Error finalizing hmac")?;
                HMac::from_digest(HashType::HmacSha256, hmac)
                    .map_err(|e| anyhow!("Error converting result to hmac: {e:?}"))
            }
            KeyReference::SemiTpm {
                primary_handle,
                hmac_public,
                hmac_private,
                ..
            } => {
                let mut hmac_pub = TPM2B_PUBLIC {
                    size: 0,
                    publicArea: unsafe { core::mem::zeroed() },
                };
                if hmac_public.len() > u16::MAX as usize {
                    bail!("hmac_public too large ({} bytes)", hmac_public.len());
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

                let mut hmac_priv = TPM2B_PRIVATE { size: 0, buffer: [0; 908] };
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

                let pub_area = read_packed(hmac_pub.publicArea);
                let key_type = read_packed(pub_area.type_);
                if key_type != TPM_ALG_KEYEDHASH {
                    bail!("Unsupported HMAC key type {key_type:#06x} (expected TPM_ALG_KEYEDHASH)");
                }
                let scheme = unsafe { read_packed(pub_area.parameters.keyedHashDetail.scheme) };
                let scheme_id = read_packed(scheme.scheme);
                if scheme_id != TPM_ALG_HMAC {
                    bail!("HMAC key has non-HMAC scheme: {scheme_id:#06x}");
                }
                let key_hash_alg = unsafe { read_packed(scheme.details.hmac.hashAlg) };
                let hash_type = match key_hash_alg {
                    TPM_ALG_SHA256 => HashType::Sha256,
                    TPM_ALG_SHA384 => HashType::Sha384,
                    other => bail!("Unsupported hash algorithm: {other:#06x}"),
                };

                let session = pw_session();
                let mut hmac_handle: TPM_HANDLE = 0;
                let mut name = TPM2B_NAME { size: 0, name: [0; 66] };
                let s = unsafe {
                    Tpm2Load(
                        *primary_handle,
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

                let inner = (|| -> Result<HMac> {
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
                    let hmac_bytes = out_hmac.buffer[..out_hmac.size as usize].to_vec();
                    HMac::from_digest(hash_type, hmac_bytes)
                        .map_err(|e| anyhow!("Error converting result to hmac: {e:?}"))
                })();

                flush_quietly(hmac_handle, "hmac_handle");
                inner
            }
        }
    }
}

// =============================================================================
// Marshal helpers
// =============================================================================

fn marshal_public(p: &TPM2B_PUBLIC) -> Result<Vec<u8>> {
    let total = (read_packed(p.size) as usize)
        .checked_add(2)
        .context("size overflow")?;
    if total > u16::MAX as usize {
        bail!("TPM2B_PUBLIC size too large ({total})");
    }
    let mut buf = vec![0u8; total];
    let s = unsafe { TPM2B_PUBLIC_Mashal(p, buf.as_mut_ptr(), buf.len() as u16) };
    if s != Status::SUCCESS {
        bail!("TPM2B_PUBLIC_Mashal failed: {s:?}");
    }
    Ok(buf)
}

fn marshal_private(p: &TPM2B_PRIVATE) -> Result<Vec<u8>> {
    let total = (read_packed(p.size) as usize)
        .checked_add(2)
        .context("size overflow")?;
    if total > u16::MAX as usize {
        bail!("TPM2B_PRIVATE size too large ({total})");
    }
    let mut buf = vec![0u8; total];
    let s = unsafe { TPM2B_PRIVATE_Mashal(p, buf.as_mut_ptr(), buf.len() as u16) };
    if s != Status::SUCCESS {
        bail!("TPM2B_PRIVATE_Mashal failed: {s:?}");
    }
    Ok(buf)
}

