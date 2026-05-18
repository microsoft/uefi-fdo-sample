#![no_main]
#![no_std]

use uefi::mem::memory_map::{MemoryMap, MemoryType};
use uefi::proto::console::serial::Serial;
use uefi::proto::device_path::build::{self, DevicePathBuilder};
use uefi::proto::device_path::messaging::Vendor;
use uefi::{print, println, system};
use uefi::fs::PathBuf;
extern crate alloc;

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{
    borrow::Borrow,
    convert::TryFrom,
    ffi::c_int,
    ptr::{self, NonNull},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use log::{info, trace};
use rand::Rng;

use uefi::{
    boot, cstr16,
    data_types::CString16,
    guid,
    prelude::*,
    runtime,
    runtime::{ResetType, VariableAttributes, VariableVendor},
    table, CStr16, Char16, Guid,
};
use uefi_raw::Status;

use fdo_data_formats::{
    cborparser::ParsedArray,
    constants::{
        DeviceSigType, ErrorCode, HeaderKeys, MessageType, RendezvousProtocolValue,
        TransportProtocol,
    },
    enhanced_types::{RendezvousInterpretedDirective, RendezvousInterpreterSide},
    messages,
    ownershipvoucher::{OwnershipVoucher, OwnershipVoucherHeader},
    types::{
        new_eat, COSEHeaderMap, COSESign, CipherSuite, EATokenPayload, HMac, KexSuite,
        KeyDeriveSide, KeyExchange, Nonce, PayloadCreating, SigInfo, TO1DataPayload,
        TO2AddressEntry, TO2ProveDevicePayload, TO2ProveOVHdrPayload, UnverifiedValue,
    },
    DeviceCredential, ProtocolVersion, Serializable,
};
use fdo_http_wrapper::client::{RequestResult, ServiceClient};
use fdo_util::device_credential_locations;
use fdo_util::device_credential_locations::UsableDeviceCredentialLocation;
use core::ffi::c_void;

mod reencrypt;
mod serviceinfo;

// =============================================================================
// EDK II FFI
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

    pub fn DpcLibConstructor(
        ImageHandle: Handle,
        SystemTable: *mut uefi_raw::table::system::SystemTable,
    ) -> Status;

    pub fn OpensslLibConstructor() -> Status;

    pub fn HttpBootFetchToAllocatedBuffer(
        url: *const u16,
        max_image_size: usize,
        buffer: *mut *mut c_void,
        buffer_size: *mut usize,
        page_count: *mut usize,
    ) -> Status;

    pub fn HttpBootBootIsoFromBuffer(
        image_buffer: *mut c_void,
        image_size: usize,
        bootloader_path: *const u16, // NULL => default
    ) -> Status;

}

static mut G_IMAGE_BUFFER: *mut c_void = core::ptr::null_mut();
static mut G_IMAGE_SIZE: usize = 0;
static mut G_IMAGE_PAGES: usize = 0;

// =============================================================================
// Constants
// =============================================================================

#[cfg(uefi_filesystem)]
const DEVICE_ONBOARDING_EXECUTED_MARKER_FILE: &str =
    "\\fdo_config\\device_onboarding_performed";

const PROVISION_OS_HTTPS_SERVER: &str = "https://invalid.server.com"";
const PROVISION_OS_FILENAME: &str = "/provision-os.iso";

// Marker (when `uefi_filesystem` is OFF) lives as a UEFI variable.
const ONBOARDING_PERFORMED_GUID: &VariableVendor =
    &VariableVendor(guid!("d5860f66-c17f-11f0-91d9-00155d901005"));
const ONBOARDING_PERFORMED_VAR: &CStr16 = cstr16!("OnboardingPerformed");
const ONBOARDING_PERFORMED_ATTRS: VariableAttributes = VariableAttributes::NON_VOLATILE
    .union(VariableAttributes::BOOTSERVICE_ACCESS)
    .union(VariableAttributes::RUNTIME_ACCESS);

// Rendezvous delays
const RV_DEFAULT_DELAY_SEC: u32 = 120;
const RV_DEFAULT_DELAY_OFFSET: u32 = 30;


// =============================================================================
// CA-trust-store provisioning  (UEFI EFI_TLS_CA_CERTIFICATE variable)
// =============================================================================

const EFI_TLS_CA_CERTIFICATE_VARIABLE_GUID: &VariableVendor =
    &VariableVendor(guid!("fd2340d0-3dab-4349-a6c7-3b4f12b48eae"));
const EFI_CERT_X509_GUID: Guid = guid!("a5c059a1-94e4-4aa7-87b5-ab155c2bf072");
const EFI_CACERT_VARNAME: &CStr16 = cstr16!("TlsCaCertificate");
const CACERT_VARATTR: VariableAttributes = VariableAttributes::NON_VOLATILE
    .union(VariableAttributes::BOOTSERVICE_ACCESS)
    .union(VariableAttributes::RUNTIME_ACCESS);

// TODO(CA-CERT-PROVISIONING): these are placeholders. Real DER bytes
// must be supplied (linked into the image as a `&'static [u8]`, read
// from the EFI System Partition, or provisioned via a vendor variable).
// `set_ca_cert()` will refuse to run if any of them is still all-zero.
const FDO_RV_CA_CERT: &[u8] = &[0u8; 2048];
const FDO_ONBOARD_CA_CERT: &[u8] = &[0u8; 2048];
const HTTPS_SERVER_CA_CERT: &[u8] = &[0u8; 2048];


/* EFI_SIGNATURE_LIST header = 16 (SignatureType GUID) + 4 (SignatureListSize) + 4 (SignatureHeaderSize) + 4 (SignatureSize)
   Each EFI_SIGNATURE_DATA  = 16 (SignatureOwner GUID) + cert bytes  */
const FDO_SERVER_SIGNATURE_LIST_SIZE: usize = 16 + 4 + 4 + 4 + 16 + FDO_RV_CA_CERT.len();
const HTTPS_SERVER_SIGNATURE_LIST_SIZE: usize = 16 + 4 + 4 + 4 + 16 + HTTPS_SERVER_CA_CERT.len();
const FDO_ONBOARD_SERVER_SIGNATURE_LIST_SIZE: usize = 16 + 4 + 4 + 4 + 16 + FDO_ONBOARD_CA_CERT.len();

const TOTAL_SIZE: usize =
    FDO_SERVER_SIGNATURE_LIST_SIZE + HTTPS_SERVER_SIGNATURE_LIST_SIZE + FDO_ONBOARD_SERVER_SIGNATURE_LIST_SIZE;

fn provision_os_url() -> String {
    format!("{PROVISION_OS_HTTPS_SERVER}{PROVISION_OS_FILENAME}")
}

fn ca_cert_blob_is_unprovisioned(blob: &[u8]) -> bool {
    blob.iter().all(|&b| b == 0)
}

fn signature_list_size(cert: &[u8]) -> usize {
    16 + 4 + 4 + 4 + 16 + cert.len()
}

fn write_signature_list(buf: &mut [u8], cert: &[u8]) -> Result<usize> {
    let list_size = signature_list_size(cert);
    if buf.len() < list_size {
        bail!("CA signature list buffer too small ({} < {list_size})", buf.len());
    }

    let sig_size_u32 =
        u32::try_from(16 + cert.len()).context("SignatureSize overflows u32")?;
    let list_size_u32 =
        u32::try_from(list_size).context("SignatureListSize overflows u32")?;

    buf[0..16].copy_from_slice(&EFI_CERT_X509_GUID.to_bytes());
    buf[16..20].copy_from_slice(&list_size_u32.to_le_bytes());
    buf[20..24].copy_from_slice(&0u32.to_le_bytes());
    buf[24..28].copy_from_slice(&sig_size_u32.to_le_bytes());
    buf[28..44].copy_from_slice(&[0u8; 16]);
    buf[44..(44 + cert.len())].copy_from_slice(cert);

    Ok(list_size)
}
fn clear_ca_cert_variable() -> Result<()> {
    let exists = runtime::variable_exists(
        EFI_CACERT_VARNAME,
        EFI_TLS_CA_CERTIFICATE_VARIABLE_GUID,
    )
    .map_err(|e| anyhow!("variable_exists(TlsCaCertificate) failed: {e:?}"))?;

    if !exists {
        log::trace!("TlsCaCertificate variable not present; nothing to clear");
        return Ok(());
    }

    runtime::set_variable(
        EFI_CACERT_VARNAME,
        EFI_TLS_CA_CERTIFICATE_VARIABLE_GUID,
        runtime::VariableAttributes::empty(),
        &[],
    )
    .map_err(|e| anyhow!("failed to clear TlsCaCertificate variable: {e:?}"))?;
    log::info!("Cleared TlsCaCertificate variable");
    Ok(())
}

fn set_ca_cert() -> Result<()> {
    let certs: [(&str, &[u8]); 3] = [
        ("FDO_RV_CA_CERT", FDO_RV_CA_CERT),
        ("HTTPS_SERVER_CA_CERT", HTTPS_SERVER_CA_CERT),
        ("FDO_ONBOARD_CA_CERT", FDO_ONBOARD_CA_CERT),
    ];

    let provisioned: Vec<(&str, &[u8])> = certs
        .iter()
        .copied()
        .filter(|(_, cert)| !ca_cert_blob_is_unprovisioned(cert))
        .collect();

    if provisioned.is_empty() {
        log::warn!(
            "No CA certificate blobs are provisioned; clearing any existing \
             TlsCaCertificate variable to avoid stale trust data. \
             HTTP endpoints can still work, but HTTPS connections may fail \
             until CA certs are provisioned."
        );
        clear_ca_cert_variable()?;
        return Ok(());
    }

    let cert_count = provisioned.len();
    let total_size: usize = provisioned
        .iter()
        .map(|(_, cert)| signature_list_size(cert))
        .sum();

    let mut cacert_sign_list = vec![0u8; total_size];
    let mut offset = 0usize;

    for (name, cert) in provisioned {
        let written = write_signature_list(&mut cacert_sign_list[offset..], cert)
            .with_context(|| format!("failed to encode CA certificate {name}"))?;
        offset += written;
    }

    runtime::set_variable(
        EFI_CACERT_VARNAME,
        EFI_TLS_CA_CERTIFICATE_VARIABLE_GUID,
        CACERT_VARATTR,
        &cacert_sign_list,
    )
    .map_err(|e| anyhow!("failed to set TlsCaCertificate variable: {e:?}"))?;

    log::info!(
        "Installed {cert_count} CA certificate(s) into TlsCaCertificate"
    );
    Ok(())
}
// =============================================================================
// Onboarding-executed marker
// =============================================================================

fn marker_exists() -> bool {
    #[cfg(uefi_filesystem)]
    {
        uefi::fs::helper::read(DEVICE_ONBOARDING_EXECUTED_MARKER_FILE).is_ok()
    }
    #[cfg(not(uefi_filesystem))]
    {
        runtime::get_variable_boxed(ONBOARDING_PERFORMED_VAR, ONBOARDING_PERFORMED_GUID).is_ok()
    }
}

fn mark_device_onboarding_executed() -> Result<()> {
    #[cfg(uefi_filesystem)]
    {
        uefi::fs::helper::write(DEVICE_ONBOARDING_EXECUTED_MARKER_FILE, b"executed".to_vec())
            .map_err(|e| anyhow!("Error creating executed marker file: {e:?}"))
    }
    #[cfg(not(uefi_filesystem))]
    {
        runtime::set_variable(
            ONBOARDING_PERFORMED_VAR,
            ONBOARDING_PERFORMED_GUID,
            ONBOARDING_PERFORMED_ATTRS,
            b"executed",
        )
        .map_err(|e| anyhow!("Error writing OnboardingPerformed variable: {e:?}"))
    }
}

// =============================================================================
// Errors
// =============================================================================

// Encapsulates errors caused during TO1/TO2
#[derive(Debug)]
struct ErrorResult {
    e_code: ErrorCode,
    e_string: &'static str,
    message: MessageType,
    error: anyhow::Error,
}

impl ErrorResult {
    fn new(
        e_code: ErrorCode,
        e_string: &'static str,
        message: MessageType,
        error: anyhow::Error,
    ) -> Self {
        ErrorResult {
            e_code,
            e_string,
            message,
            error,
        }
    }
}

#[derive(Debug)]
enum ClientError {
    Response(ErrorResult),
    Request(ErrorResult),
}

// Send the ErrorMessage upstream so the server can clean
// up the session instead of waiting on a timeout.
fn send_client_error(client: &mut ServiceClient, error: &ErrorResult) {
    // 16 random bytes used as the correlation ID (upstream uses uuid::v4,
    // which is std-only; we use OpenSSL's RNG instead).
    let mut id_bytes = [0u8; 16];
    if let Err(e) = openssl::rand::rand_bytes(&mut id_bytes) {
        log::warn!("send_client_error: rand_bytes failed: {e:?}");
        // Fall back to all-zero id; we still want to deliver the error.
    }
    let correlation_id = u128::from_le_bytes(id_bytes);

    let msg = messages::v11::ErrorMessage::new(
        error.e_code,
        error.message,
        error.e_string.to_string(),
        correlation_id,
    );
    log::trace!("send_client_error: {msg:?}");
    let _ignored: RequestResult<messages::v11::ErrorMessage> = client.send_request(msg, None);
}

// =============================================================================
// Helpers
// =============================================================================

fn get_to2_urls(entries: &[TO2AddressEntry]) -> Vec<String> {
    let mut urls = Vec::new();
    for addr_entry in entries {
        let prot_text = match addr_entry.protocol() {
            TransportProtocol::Http => "http",
            TransportProtocol::Https => "https",
            _ => continue,
        };
        if let Some(dns_name) = addr_entry.dns() {
            urls.push(format!(
                "{}://{}:{}",
                prot_text,
                dns_name,
                addr_entry.port()
            ));
        }
        if let Some(ip_address) = addr_entry.ip() {
            urls.push(format!(
                "{}://{}:{}",
                prot_text,
                ip_address,
                addr_entry.port()
            ));
        }
    }

    urls
}

fn get_client_list(rv_entry: &RendezvousInterpretedDirective) -> Result<Vec<ServiceClient>> {
    log::trace!("Getting client list from rv_entry {:?}", rv_entry);
    let mut service_client_list = Vec::new();

    let urls = rv_entry.get_urls();
    if urls.is_empty() {
        log::trace!("No URLs found");
    }
    if rv_entry.bypass {
        bail!("Rendezvous Bypass is not yet implemented");
    }
    if rv_entry.wifi_ssid.is_some() {
        bail!("Rendezvous WiFi configuration is not yet implemented");
    }
    if rv_entry.user_input {
        bail!("Rendezvous User Input is not yet implemented");
    }
    if rv_entry.protocol != RendezvousProtocolValue::Http
        && rv_entry.protocol != RendezvousProtocolValue::Https
    {
        bail!("Non-HTTP(S) protocol is not implemented");
    }
    for url in &urls {
        service_client_list.push(fdo_http_wrapper::client::ServiceClient::new(
            ProtocolVersion::Version1_1,
            url,
        ));
    }
    log::trace!("Client list: {:?}", service_client_list);
    Ok(service_client_list)
}

/// TO1: Sends HelloRV, Receives HelloRVAck
fn perform_hellorv(
    devcred: &dyn DeviceCredential,
    client: &mut ServiceClient,
) -> Result<COSESign, ClientError> {
    // ALG-DOWNGRADE (vs upstream StSECP384R1)
    let sig_type = DeviceSigType::StSECP256R1;

    let hello_rv = messages::v11::to1::HelloRV::new(
        devcred.device_guid().clone(),
        SigInfo::new(sig_type, vec![]),
    );
    let hello_rv_ack: RequestResult<messages::v11::to1::HelloRVAck> =
        client.send_request(hello_rv, None);
    let hello_rv_ack = hello_rv_ack
        .map_err(|e| anyhow!("Error sending HelloRV: {e:?}"))
        .map_err(|e| {
            ClientError::Request(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error sending HelloRV",
                MessageType::TO1HelloRV,
                e,
            ))
        })?;
    log::trace!("Hello RV ack: {:?}", hello_rv_ack);

    let b_sig_info = hello_rv_ack.b_signature_info();
    /*trace!(
        "perform_hellorv: server sig_type={:?} expected={sig_type:?}",
        b_sig_info.sig_type()
    );*/
    if b_sig_info.sig_type() != sig_type {
        return Err(ClientError::Response(ErrorResult::new(
            ErrorCode::InvalidMessageError,
            "Unsupported sig type returned",
            MessageType::TO1HelloRVAck,
            anyhow!("Unsupported sig type returned"),
        )));
    }
    if !b_sig_info.info().is_empty() {
        return Err(ClientError::Response(ErrorResult::new(
            ErrorCode::InvalidMessageError,
            "Non-empty sig info returned",
            MessageType::TO1HelloRVAck,
            anyhow!("Non-empty sig info returned"),
        )));
    }
    let nonce4 = hello_rv_ack.nonce4();

    // Create EAT payload
    let eat: EATokenPayload<PayloadCreating> =
        new_eat::<bool>(None, nonce4.clone(), devcred.device_guid().clone())
            .map_err(|e| anyhow!("Error creating EATokenPayload: {e:?}"))
            .map_err(|e| {
                ClientError::Request(ErrorResult::new(
                    ErrorCode::InternalServerError,
                    "Error creating EATokenPayload",
                    MessageType::TO1HelloRVAck,
                    e,
                ))
            })?;

    // Create signature over nonce4
    let signer = devcred
        .get_signer()
        .context("Error getting Cose signer")
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error getting Cose signer",
                MessageType::TO1HelloRVAck,
                e,
            ))
        })?;
    let token = COSESign::from_eat(eat, None, signer.as_ref())
        .map_err(|e| anyhow!("Error signing new token: {e:?}"))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error signing new token",
                MessageType::TO1HelloRVAck,
                e,
            ))
        })?;
    Ok(token)
}

/// TO1: Sends ProveToRV, Receives RVRedirect
fn perform_provetorv(
    token: COSESign,
    client: &mut ServiceClient,
) -> Result<COSESign, ClientError> {
    let prove_to_rv = messages::v11::to1::ProveToRV::new(token);
    let rv_redirect: RequestResult<messages::v11::to1::RVRedirect> =
        client.send_request(prove_to_rv, None);
    let rv_redirect = rv_redirect
        .map_err(|e| anyhow!("Error proving self to rendezvous server: {e:?}"))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InvalidMessageError,
                "Error proving self to rendezvous server",
                MessageType::TO1RVRedirect,
                e,
            ))
        })?;
    // Done!
    Ok(rv_redirect.into_to1d())
}

fn perform_to1(
    devcred: &dyn DeviceCredential,
    client: &mut ServiceClient,
) -> Result<COSESign> {
    /*log::trace!(
        "Starting TO1 with credential {:?} and client {:?}",
        devcred,
        client
    );*/
	log::info!("TO1.HelloRV, TO1.HelloRVAck");
    // Send: HelloRV, Receive: HelloRVAck
    let token = match perform_hellorv(devcred, client) {
        Ok(token) => token,
        Err(e) => match e {
            ClientError::Request(e) => {
                send_client_error(client, &e);
                bail!(e.error);
            }
            ClientError::Response(e) => {
                send_client_error(client, &e);
                bail!(e.error);
            }
        },
    };

    // Send: ProveToRV, Receive: RVRedirect
	log::info!("TO1.ProveToRV, TO1.RVRedirect");
    match perform_provetorv(token, client) {
        Ok(to1d) => Ok(to1d),
        Err(e) => match e {
            ClientError::Request(e) => {
                send_client_error(client, &e);
                bail!(e.error);
            }
            ClientError::Response(e) => {
                send_client_error(client, &e);
                bail!(e.error);
            }
        },
    }
}

fn get_rv_info(devcred: &dyn DeviceCredential) -> Result<Vec<RendezvousInterpretedDirective>> {
    // Determine RV info
    let rv_info = devcred
        .rendezvous_info()
        .to_interpreted(RendezvousInterpreterSide::Device)
        .map_err(|e| anyhow!("Error parsing rendezvous directives: {e:?}"))?;
    if rv_info.is_empty() {
        bail!("No rendezvous information found that's usable for the device");
    }
    //log::trace!("Rendezvous info: {:?}", rv_info);
    Ok(rv_info)
}

fn get_to1d(
    devcred: &dyn DeviceCredential,
    mut client_list: Vec<ServiceClient>,
) -> Result<COSESign> {
    for client in client_list.as_mut_slice() {
        match perform_to1(devcred, client)
             .context("Error performing TO1")
        {
            Ok(to1) => {
                return Ok(to1);
            }
            Err(e) => {
                log::error!("{} with {:?}", e, client);
                continue;
            }
        }
    }
    bail!("Couldn't get TO1 from any Rendezvous server!")
}

fn get_ov_entries(
    client: &mut ServiceClient,
    num_entries: u16,
) -> Result<ParsedArray<fdo_data_formats::cborparser::ParsedArraySizeDynamic>> {
    let mut entries = ParsedArray::new_empty();

    for entry_num in 0..num_entries {
        let entry_result: RequestResult<messages::v11::to2::OVNextEntry> = client
            .send_request(
                messages::v11::to2::GetOVNextEntry::new(entry_num as u8),
                None,
            );
        let entry_result =
            entry_result.map_err(|e| anyhow!("Error getting OV entry num {entry_num}: {e:?}"))?;
        if entry_result.entry_num() != entry_num {
            bail!(
                "Owner onboarding service returned OV entry {}, when we asked for {}",
                entry_result.entry_num(),
                entry_num
            );
        }

        let entry = entry_result.into_entry();
        entries
            .push(&entry)
            .map_err(|e| anyhow!("Error adding Ownership Voucher entry: {e:?}"))?;
    }
    Ok(entries)
}

fn get_nonce(message_type: MessageType) -> Result<Nonce, ClientError> {
    Nonce::new()
        .map_err(|e| anyhow!("Error generating nonce: {e:?}"))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error generating nonce",
                message_type,
                e,
            ))
        })
}

/// TO2: Sends HelloDevice, Receives ProveOVHdr
fn perform_hellodevice(
    devcred: &dyn DeviceCredential,
    client: &mut ServiceClient,
    nonce5: Nonce,
    sigtype: DeviceSigType,
    kexsuite: KexSuite,
    ciphersuite: CipherSuite,
) -> Result<(COSESign, UnverifiedValue<TO2ProveOVHdrPayload>, HMac), ClientError> {
    let prove_ov_hdr: RequestResult<messages::v11::to2::ProveOVHdr> = client
        .send_request(
            messages::v11::to2::HelloDevice::new(
                devcred.device_guid().clone(),
                nonce5.clone(),
                kexsuite,
                ciphersuite,
                SigInfo::new(sigtype, vec![]),
            ),
            None,
        );
    let prove_ov_hdr = prove_ov_hdr
        .map_err(|e| anyhow!("Error sending HelloDevice: {e:?}"))
        .map_err(|e| {
            ClientError::Request(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error sending HelloDevice",
                MessageType::TO2ProveOVHdr,
                e,
            ))
        })?;
    let prove_ov_hdr = prove_ov_hdr.into_token();

    // NOTE: At this moment, we have not yet validated the signature on it...
    // We can only do so after we got all of the OV parts..
    let prove_ov_hdr_payload: UnverifiedValue<TO2ProveOVHdrPayload> = prove_ov_hdr
        .get_payload_unverified()
        .map_err(|e| anyhow!("Error parsing unverified payload: {e:?}"))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::MessageBodyError,
                "Error parsing unverified payload",
                MessageType::TO2ProveOVHdr,
                e,
            ))
        })?;

    //log::trace!("Got an prove OV hdr payload: {:?}", prove_ov_hdr_payload);

    // Verify the nonce5 value
    if &nonce5 != prove_ov_hdr_payload.get_unverified_value().nonce5() {
        return Err(ClientError::Response(ErrorResult::new(
            ErrorCode::InvalidMessageError,
            "Nonce5 value is mismatched",
            MessageType::TO2ProveOVHdr,
            anyhow!("Nonce5 value is mismatched"),
        )));
    }

    // Check the bSigInfo is what we expect it to be
    {
        let b_signature_info = prove_ov_hdr_payload
            .get_unverified_value()
            .b_signature_info();
        if b_signature_info.sig_type() != sigtype {
            return Err(ClientError::Response(ErrorResult::new(
                ErrorCode::InvalidMessageError,
                "Invalid signature type returned",
                MessageType::TO2ProveOVHdr,
                anyhow!("Invalid signature type returned"),
            )));
        }
        if !b_signature_info.info().is_empty() {
            return Err(ClientError::Response(ErrorResult::new(
                ErrorCode::InvalidMessageError,
                "Non-empty signature info returned",
                MessageType::TO2ProveOVHdr,
                anyhow!("Non-empty signature info returned"),
            )));
        }
    }

    // Verify the HMAC, we do this in an extra scope to not leak anything untrusted out
    let header_hmac = {
        let ov_hdr_vec = prove_ov_hdr_payload.get_unverified_value().ov_header();
        let ov_hdr_hmac = prove_ov_hdr_payload.get_unverified_value().hmac();

        devcred
            .verify_hmac(ov_hdr_vec, ov_hdr_hmac)
            .map_err(|e| anyhow!("Error verifying ownership voucher HMAC: {e:?}"))
            .map_err(|e| {
                ClientError::Response(ErrorResult::new(
                    ErrorCode::InvalidMessageError,
                    "Error, invalid message",
                    MessageType::TO2ProveOVHdr,
                    e,
                ))
            })?;
        //log::trace!("Ownership Voucher HMAC validated");
        ov_hdr_hmac.clone()
    };

    // Validate the PubKeyHash
    {
        let header = prove_ov_hdr_payload.get_unverified_value().ov_header();
        let header = match OwnershipVoucherHeader::deserialize_data(header) {
            Ok(header) => header,
            Err(e) => {
                return Err(ClientError::Response(ErrorResult::new(
                    ErrorCode::MessageBodyError,
                    "Error deserializing OV Header",
                    MessageType::TO2ProveOVHdr,
                    anyhow!("OV Header deserialize failed: {:?}", e),
                )));
            }
        };
        let pubkey_hash = header
            .manufacturer_public_key_hash(devcred.manufacturer_pubkey_hash().get_type())
            .map_err(|e| anyhow!("Error computing manufacturer public key hash: {e:?}"))
            .map_err(|e| {
                ClientError::Response(ErrorResult::new(
                    ErrorCode::InvalidMessageError,
                    "Error computing manufacturer public key hash",
                    MessageType::TO2ProveOVHdr,
                    e,
                ))
            })?;
        devcred
            .manufacturer_pubkey_hash()
            .compare(&pubkey_hash)
            .map_err(|e| anyhow!("Error comparing manufacturer public key hash: {e:?}"))
            .map_err(|e| {
                ClientError::Response(ErrorResult::new(
                    ErrorCode::InvalidMessageError,
                    "Error comparing manufacturer public key hash",
                    MessageType::TO2ProveOVHdr,
                    e,
                ))
            })?;
    }
    Ok((prove_ov_hdr, prove_ov_hdr_payload, header_hmac))
}

fn get_nonce6(prove_ov_hdr: &COSESign) -> Result<Nonce, ClientError> {
    // Get nonce6
    let nonce6: Nonce = {
        prove_ov_hdr
            .get_unprotected_value(HeaderKeys::CUPHNonce)
            .map_err(|e| anyhow!("Error getting nonce6: {:?}", e))
            .map_err(|e| {
                ClientError::Response(ErrorResult::new(
                    ErrorCode::MessageBodyError,
                    "Error getting nonce6",
                    MessageType::TO2ProveOVHdr,
                    e,
                ))
            })?
            .ok_or_else(|| {
                ClientError::Response(ErrorResult::new(
                    ErrorCode::MessageBodyError,
                    "Missing nonce6",
                    MessageType::TO2ProveOVHdr,
                    anyhow!("Missing nonce6"),
                ))
            })?
    };
    Ok(nonce6)
}

fn get_and_verify_ov_header_signature(
    client: &mut ServiceClient,
    prove_ov_hdr: &COSESign,
    prove_ov_hdr_payload: &UnverifiedValue<TO2ProveOVHdrPayload>,
    header_hmac: HMac,
    to1d: &COSESign,
) -> Result<TO2ProveOVHdrPayload, ClientError> {
    // Get the other OV entries
    let ov_entries = get_ov_entries(
        client,
        prove_ov_hdr_payload.get_unverified_value().num_ov_entries(),
    )
    .context("Error getting remaining OV entries")
    .map_err(|e| {
        ClientError::Response(ErrorResult::new(
            ErrorCode::InternalServerError,
            "Error getting remaining OV entries",
            MessageType::TO2OVNextEntry,
            e,
        ))
    })?;

    // At this moment, we have validated all we can, we'll check the signature later (After we get the final bits of the OV)
    let ownership_voucher = {
        let header = prove_ov_hdr_payload.get_unverified_value().ov_header();
        OwnershipVoucher::from_parts(ProtocolVersion::Version1_1, header, header_hmac, ov_entries)
    }
    .map_err(|e| anyhow!("Error reconstructing Ownership Voucher: {e:?}"))
    .map_err(|e| {
        ClientError::Response(ErrorResult::new(
            ErrorCode::MessageBodyError,
            "Error reconstructing Ownership Voucher",
            MessageType::TO2OVNextEntry,
            e,
        ))
    })?;
	/*
    log::trace!(
        "Reconstructed full ownership voucher: {:?}",
        ownership_voucher
    );*/

    // Get the last entry of the ownership voucher, this automatically validates everything (yay abstraction!)
    let ov_owner_entry = ownership_voucher
        .iter_entries()
        .map_err(|e| anyhow!("Error initializing iterator: {e:?}"))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error initializing iterator",
                MessageType::TO2OVNextEntry,
                e,
            ))
        })?
        .last()
        .context("Error validating ownership voucher")
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InvalidMessageError,
                "Error validating ownership voucher",
                MessageType::TO2OVNextEntry,
                e,
            ))
        })?
        .map_err(|e| anyhow!("Last entry on ownership voucher was wrong: {e:?}"))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InvalidMessageError,
                "Last entry on ownership voucher was wrong",
                MessageType::TO2OVNextEntry,
                e,
            ))
        })?;
    //log::trace!("Got owner entry: {:?}", ov_owner_entry);

    // Now, we can finally verify the OV Header signature we got at the top!
    let prove_ov_hdr_payload: TO2ProveOVHdrPayload = prove_ov_hdr
        .get_payload(ov_owner_entry.public_key().pkey())
        .map_err(|e| anyhow!("Error validating ProveOVHdr signature: {e:?}"))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InvalidMessageError,
                "Error validating ProveOVHdr signature",
                MessageType::TO2OVNextEntry,
                e,
            ))
        })?;
    /*log::trace!(
        "ProveOVHdr validated with public key: {:?}",
        ov_owner_entry.public_key()
    );*/

    // Verify that to1d was signed by the current owner
    to1d.verify(ov_owner_entry.public_key().pkey())
        .map_err(|e| anyhow!("Error validating to1d after receiving full ownership voucher: {:?}", e))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InvalidMessageError,
                "Error validating to1d after receiving full ownership voucher",
                MessageType::TO2OVNextEntry,
                e,
            ))
        })?;
    Ok(prove_ov_hdr_payload)
}

fn perform_key_derivation(
    client: &mut ServiceClient,
    prove_ov_hdr_payload: TO2ProveOVHdrPayload,
    kexsuite: KexSuite,
    ciphersuite: CipherSuite,
) -> Result<(KeyExchange, fdo_http_wrapper::EncryptionKeys), ClientError> {
    let non_interoperable_kdf_required =
        client.non_interoperable_kdf_required().ok_or_else(|| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error getting non-interoperable KDF requirement",
                MessageType::TO2OVNextEntry,
                anyhow!("Error getting non-interoperable KDF requirement"),
            ))
        })?;

    // Perform the key derivation
    let a_key_exchange = prove_ov_hdr_payload.a_key_exchange();
    let b_key_exchange = KeyExchange::new(kexsuite)
        .map_err(|e| anyhow!("Error creating device side of key exchange: {e:?}"))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error creating device side of key exchange",
                MessageType::TO2OVNextEntry,
                e,
            ))
        })?;

    let new_keys = b_key_exchange
        .derive_key(
            KeyDeriveSide::Device,
            ciphersuite,
            a_key_exchange,
            non_interoperable_kdf_required,
        )
        .map_err(|e| anyhow!("Error performing key derivation: {e:?}"))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error performing key derivation",
                MessageType::TO2OVNextEntry,
                e,
            ))
        })?;
    let new_keys = fdo_http_wrapper::EncryptionKeys::from_derived(ciphersuite, new_keys);

    Ok((b_key_exchange, new_keys))
}

/// TO2: Sends ProveDevice, Receives SetupDevice
fn perform_provedevice(
    devcred: &dyn DeviceCredential,
    client: &mut ServiceClient,
    b_key_exchange: KeyExchange,
    nonce6: &Nonce,
    nonce7: &Nonce,
    new_keys: fdo_http_wrapper::EncryptionKeys,
) -> Result<(), ClientError> {
    let prove_device_payload = TO2ProveDevicePayload::new(
        b_key_exchange
            .get_public()
            .map_err(|e| anyhow!("Error building our public: {:?}", e))
            .map_err(|e| {
                ClientError::Response(ErrorResult::new(
                    ErrorCode::InternalServerError,
                    "Error building prove device payload",
                    MessageType::TO2OVNextEntry,
                    e,
                ))
            })?,
    );
    let prove_device_eat = new_eat(
        Some(&prove_device_payload),
        nonce6.clone(),
        devcred.device_guid().clone(),
    )
    .map_err(|e| anyhow!("Error building provedevice EAT: {:?}", e))
    .map_err(|e| {
        ClientError::Response(ErrorResult::new(
            ErrorCode::InternalServerError,
            "Error building provedevice EAT",
            MessageType::TO2OVNextEntry,
            e,
        ))
    })?;
    let mut prove_device_eat_unprotected = COSEHeaderMap::new();
    prove_device_eat_unprotected
        .insert(HeaderKeys::EUPHNonce, &nonce7)
        .map_err(|e| anyhow!("Error adding nonce7 to unprotected: {:?}", e))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::MessageBodyError,
                "Error adding nonce7 to unprotected",
                MessageType::TO2OVNextEntry,
                e,
            ))
        })?;
    let signer = devcred
        .get_signer()
        .context("Error getting Cose signer")
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error getting Cose signer",
                MessageType::TO2OVNextEntry,
                e,
            ))
        })?;
    let prove_device_token = COSESign::from_eat(
        prove_device_eat,
        Some(prove_device_eat_unprotected),
        signer.as_ref(),
    )
    .map_err(|e| anyhow!("Error signing ProveDevice EAT: {e:?}"))
    .map_err(|e| {
        ClientError::Response(ErrorResult::new(
            ErrorCode::InternalServerError,
            "Error signing ProveDevice EAT",
            MessageType::TO2OVNextEntry,
            e,
        ))
    })?;

    //log::trace!("Prepared prove_device_token: {:?}", prove_device_token);
    let prove_device_msg = messages::v11::to2::ProveDevice::new(prove_device_token);
    let setup_device: RequestResult<messages::v11::to2::SetupDevice> =
        client.send_request(prove_device_msg, Some(new_keys));
    let setup_device = setup_device.map_err(|e| anyhow!("Error proving device: {:?}", e)).map_err(|e| {
        ClientError::Response(ErrorResult::new(
            ErrorCode::InternalServerError,
            "Error proving device",
            MessageType::TO2SetupDevice,
            e,
        ))
    })?;
    log::trace!("Got setup_device response: {:?}", setup_device);

    Ok(())
}

/// TO2: Sends DeviceServiceInfoReady, Receives OwnerService
fn perform_deviceserviceinfoready(client: &mut ServiceClient) -> Result<(), ClientError> {
    let owner_service_info_ready: RequestResult<messages::v11::to2::OwnerServiceInfoReady> = client
        .send_request(
            messages::v11::to2::DeviceServiceInfoReady::new(None, None),
            None,
        );
    let owner_service_info_ready = owner_service_info_ready
        .map_err(|e| anyhow!("Error getting OwnerServiceInfoReady: {:?}", e))
        .map_err(|e| {
            ClientError::Response(ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error getting OwnerServiceInfoReady",
                MessageType::TO2OwnerServiceInfoReady,
                e,
            ))
        })?;
    log::trace!(
        "Received OwnerServiceInfoReady: {:?}",
        owner_service_info_ready
    );
    Ok(())
}

/// TO2: Sends Done, Receives Done2
fn perform_done(
    nonce7: Nonce,
    nonce6: Nonce,
    client: &mut ServiceClient,
) -> Result<(), ClientError> {
    let done2: RequestResult<messages::v11::to2::Done2> = client
        .send_request(messages::v11::to2::Done::new(nonce6), None);
    let done2 = done2.map_err(|e| anyhow!("Error sending Done2: {e:?}")).map_err(|e| {
        ClientError::Response(ErrorResult::new(
            ErrorCode::InternalServerError,
            "Error sending Done2",
            MessageType::TO2Done2,
            e,
        ))
    })?;
    if &nonce7 != done2.nonce7() {
        return Err(ClientError::Response(ErrorResult::new(
            ErrorCode::InvalidMessageError,
            "Nonce7 did not match in Done2",
            MessageType::TO2Done2,
            anyhow!("Nonce7 did not match in Done2"),
        )));
    }
    Ok(())
}

fn perform_to2(
    devcredloc: &dyn UsableDeviceCredentialLocation,
    devcred: &dyn DeviceCredential,
    url: &str,
    to1d: &COSESign,
) -> Result<bool> {
    log::info!("Performing TO2 protocol, URL: {:?}", url);

    let mut client = fdo_http_wrapper::client::ServiceClient::new(ProtocolVersion::Version1_1, url);

    let nonce5 = match get_nonce(MessageType::TO1RVRedirect) {
        Ok(nonce5) => nonce5,
        Err(e) => match e {
            ClientError::Request(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
            ClientError::Response(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
        },
    };

    // ALG-DOWNGRADE (vs upstream StSECP384R1 / Ecdh384)
    let sigtype = DeviceSigType::StSECP256R1;
    let kexsuite = KexSuite::Ecdh256;
    let ciphersuite = CipherSuite::A256Gcm;

    // Send: HelloDevice, Receive: ProveOVHdr
    let (prove_ov_hdr, prove_ov_hdr_payload, header_hmac) =
        match perform_hellodevice(devcred, &mut client, nonce5, sigtype, kexsuite, ciphersuite)
        {
            Ok(values) => values,
            Err(e) => match e {
                ClientError::Request(e) => {
                    send_client_error(&mut client, &e);
                    bail!(e.error);
                }
                ClientError::Response(e) => {
                    send_client_error(&mut client, &e);
                    bail!(e.error);
                }
            },
        };
    // Get nonce6
    let nonce6 = match get_nonce6(&prove_ov_hdr) {
        Ok(nonce6) => nonce6,
        Err(e) => match e {
            ClientError::Request(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
            ClientError::Response(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
        },
    };
    // Get OV and verify its signature
    let prove_ov_hdr_payload = match get_and_verify_ov_header_signature(
        &mut client,
        &prove_ov_hdr,
        &prove_ov_hdr_payload,
        header_hmac,
        to1d,
    )
    {
        Ok(payload) => payload,
        Err(e) => match e {
            ClientError::Request(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
            ClientError::Response(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
        },
    };

    // Key derivation
    let (b_key_exchange, new_keys) = match perform_key_derivation(
        &mut client,
        prove_ov_hdr_payload,
        kexsuite,
        ciphersuite,
    )
    {
        Ok(values) => values,
        Err(e) => match e {
            ClientError::Request(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
            ClientError::Response(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
        },
    };

    // Get nonce7
    let nonce7 = match get_nonce(MessageType::TO2OVNextEntry) {
        Ok(nonce7) => nonce7,
        Err(e) => match e {
            ClientError::Request(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
            ClientError::Response(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
        },
    };

    // Send: ProveDevice, Receive: SetupDevice
	log::info!("TO2.ProveDevice, TO2.SetupDevice");
    match perform_provedevice(
        devcred,
        &mut client,
        b_key_exchange,
        &nonce6,
        &nonce7,
        new_keys,
    )
    {
        Ok(_) => (),
        Err(e) => match e {
            ClientError::Request(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
            ClientError::Response(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
        },
    };
    log::info!("TO2.DeviceServiceInfoReady, TO2.OwnerServiceInfoReady");
    // Send: DeviceServiceInfoReady, Receive: OwnerServiceInfoReady
    match perform_deviceserviceinfoready(&mut client) {
        Ok(_) => (),
        Err(e) => match e {
            ClientError::Request(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
            ClientError::Response(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
        },
    };

    // Now, the magic: performing the roundtrip! We delegated that.
	log::info!("TO2.DeviceServiceInfo, TO2.OwnerServiceInfo");
    let reboot_required = match serviceinfo::perform_to2_serviceinfos(&mut client){
        Err(serviceinfo_err) => {
            log::error!("ServiceInfo failed, error: {:?}", serviceinfo_err);
            let e_result = ErrorResult::new(
                ErrorCode::InternalServerError,
                "Error performing the ServiceInfo roundtrips",
                MessageType::TO2OwnerServiceInfo,
                anyhow!("Error performing the ServiceInfo roundtrips"),
            );
            send_client_error(&mut client, &e_result);
            bail!(e_result.error);
        }
        Ok(reboot) => reboot,
    };
    //log::trace!("Got reboot_required: {reboot_required}");

    if mark_device_onboarding_executed().is_err() {
        let e_result = ErrorResult::new(
            ErrorCode::InternalServerError,
            "Error creating the device onboarding executed marker file",
            MessageType::TO2OwnerServiceInfo,
            anyhow!("Error creating the device onboarding executed marker file"),
        );
        send_client_error(&mut client, &e_result);
        bail!(e_result.error);
    }

    if devcredloc.deactivate().is_err() {
        let e_result = ErrorResult::new(
            ErrorCode::InternalServerError,
            "Error deactivating device credential",
            MessageType::TO2OwnerServiceInfo,
            anyhow!("Error deactivating device credential"),
        );
        send_client_error(&mut client, &e_result);
        bail!(e_result.error);
    }

   // Send: Done, Receive: Done2
	log::info!("TO2.Done, TO2.Done2");
    match perform_done(nonce7, nonce6, &mut client) {
        Ok(_) => {},
        Err(e) => match e {
            ClientError::Request(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
            ClientError::Response(e) => {
                send_client_error(&mut client, &e);
                bail!(e.error);
            }
        },
    }

    // Doing platform-specific post-onboarding work (the OS image download).
    // Enable the code below to download a OS image when necessary.
    /*info!("Downloading provision OS image");
    let url_string = provision_os_url();
    let url = CString16::try_from(url_string.as_str())
        .map_err(|e| anyhow!("Cannot encode {url_string} as CString16: {e:?}"))?;

    let mut image_buffer: *mut c_void = ptr::null_mut();
    let mut image_size: usize = 0;
    let mut image_pages: usize = 0;

    let fetch_status = unsafe {
        HttpBootFetchToAllocatedBuffer(
            url.as_ptr() as *const u16,
            0, // 0 => use HTTP_BOOT_FETCH_DEFAULT_MAX_SIZE
            &mut image_buffer,
            &mut image_size,
            &mut image_pages,
        )
    };

    if fetch_status != Status::SUCCESS {
        bail!(
            "HttpBootFetchToAllocatedBuffer({url_string}) failed: {:?}",
            fetch_status
        );
    }

    unsafe {
        G_IMAGE_BUFFER = image_buffer;
        G_IMAGE_SIZE = image_size;
        G_IMAGE_PAGES = image_pages;
    }
    info!("Completed provision OS image download");*/

    Ok(reboot_required)
}

fn get_delay_between_retries(rv_entry_delay: u32) -> u32 {
    let base = if rv_entry_delay == 0 {
        RV_DEFAULT_DELAY_SEC
    } else {
        rv_entry_delay
    };
    base
}

fn sleep_between_retries(rv_entry_delay: u32) {
    let secs = get_delay_between_retries(rv_entry_delay);
    log::trace!("Sleeping for {secs} seconds (rv_entry_delay = {rv_entry_delay})");

    // Chunk the stall into 1-second slices and refresh the platform watchdog between slices. 
    const ONE_SECOND: Duration = Duration::from_secs(1);
    const WATCHDOG_TIMEOUT_S: usize = 600; // 10 min, well above our 1s slice
    const WATCHDOG_CODE: u64 = 0x10000;    // OEM range (>= 0x10000)

    for _ in 0..secs {
        // boot::stall takes a `Duration` and converts to microseconds inside.
        boot::stall(ONE_SECOND);
        let _ = boot::set_watchdog_timer(WATCHDOG_TIMEOUT_S, WATCHDOG_CODE, None);
    }
}

// =============================================================================
// Entry point
// =============================================================================

#[entry]
fn efi_main() -> Status {
    if uefi::helpers::init().is_err() {
        return Status::ABORTED;
    }
    match real_main() {
        Ok(()) => Status::SUCCESS,
        Err(e) => {
            log::error!("client-linuxapp failed: {e:#}");
            Status::ABORTED
        }
    }
}

fn real_main() -> Result<()> {
    let st = table::system_table_raw().context("Failed to get system table")?;
    let imagehdl = boot::image_handle();
	unsafe {
	    // Set gImageHandle, gBS, gST for EDK II libs.
        let s = UefiBootServicesTableLibConstructor(imagehdl, st.as_ptr());
        if s != Status::SUCCESS {
            bail!("UefiBootServicesTableLibConstructor failed: {s:?}");
        }
        // Set gRT for EDK II libs.
        let s = UefiRuntimeServicesTableLibConstructor(imagehdl, st.as_ptr());
        if s != Status::SUCCESS {
            bail!("UefiRuntimeServicesTableLibConstructor failed: {s:?}");
        }

        let s = DpcLibConstructor(imagehdl, st.as_ptr());
        if s != Status::SUCCESS {
            bail!("DxeDpcLibConstructor failed: {s:?} (DpcDxe driver missing on this platform)");
        }

        let s = OpensslLibConstructor();
        if s != Status::SUCCESS {
            bail!("OpensslLibConstructor failed: {s:?}");
        }
    }
    let st = unsafe { st.as_ref() };
    let _bt = NonNull::new(st.boot_services).context("boot services are not active")?;

    let s = unsafe { BaseRngLibConstructor() };
    if s != Status::SUCCESS {
        bail!("BaseRngLibConstructor failed: {s:?}");
    }

    // -------- TLS CA certificate provisioning ---------------------------------------------
    set_ca_cert().context("Failed to initialize TlsCaCertificate variable")?;
    info!("CA certificate initialization completed.");

    if !fdo_data_formats::interoperable_kdf_available() {
        #[cfg(allow_noninteroperable_kdf)]
        {
            log::warn!(
                "interoperable KDF unavailable; running with the \
                 non-interoperable KDF (allow_noninteroperable_kdf cfg set)"
            );
        }
        #[cfg(not(allow_noninteroperable_kdf))]
        {
            bail!(
                "interoperable KDF unavailable. Rebuild with \
                 `--cfg allow_noninteroperable_kdf` (the UEFI equivalent \
                 of upstream's ALLOW_NONINTEROPERABLE_KDF=1) to override."
            );
        }
    }
    if marker_exists() {
        info!("Device-onboarding marker present; skipping FDO onboarding.");
        // TODO(REENCRYPT): mirror upstream's
        //   reencrypt::perform_required_reencrypts()?;
        // once a UEFI-friendly equivalent of LUKS-rewrap exists.
        return Ok(());
    }

    let devcred_location = match device_credential_locations::find() {
        None => {
            log::info!("No usable device credential located, skipping Device Onboarding");
            return Ok(());
        }
        Some(Err(e)) => {
            log::error!("Error opening device credential: {:?}", e);
            return Err(e).context("Error getting device credential at any of the known locations");
        }
        Some(Ok(dc)) => dc,
    };

    //log::info!("Found device credential at {:?}", devcred_location);

    let dc = devcred_location
        .read()
		.context("Error reading device credential")?;
    log::trace!("Device credential: {:?}", dc);

    if !dc.is_active() {
        log::info!("Device credential deactivated, skipping Device Onboarding");
        return Ok(());
    }
    if dc.protocol_version() != ProtocolVersion::Version1_1 {
        bail!(
            "Device credential protocol version {} not supported",
            dc.protocol_version()
        );
    }

    // Get rv entries
    let rv_info = get_rv_info(dc.as_ref()).context("Failed to get rv_info")?;
    let mut onboarding_performed = false;
    let mut reboot_si_required = false;
    let mut rv_entry_delay = 0;

    loop {
        for rv_entry in rv_info.iter() {
            rv_entry_delay = rv_entry.delay;

            let client_list = match get_client_list(rv_entry) {
                Ok(client_list) => client_list,
                Err(e) => {
                    log::error!(
                        "Error {:?} getting usable rendezvous client list from rv_entry {:?}",
                        e,
                        rv_entry
                    );
                    continue;
                }
            };

            // Get owner info
            log::info!("TO1: Started");
            let to1d = get_to1d(dc.as_ref(), client_list);
            let to1d = match to1d {
                Ok(to1d) => to1d,
                Err(e) => {
                    log::error!(
                        "Error {:?} getting usable To1d from rv_entry {:?}",
                        e,
                        rv_entry
                    );
                    continue;
                }
            };

            log::info!("TO1:Completed");
            let to1d_payload: UnverifiedValue<TO1DataPayload> = match to1d.get_payload_unverified()
            {
                Ok(to1d_payload) => to1d_payload,
                Err(e) => {
                    log::trace!(
                        "Error getting TO1 payload unverified {:?} with rv_entry {:?}",
                        e,
                        rv_entry
                    );
                    continue;
                }
            };

            // Contact owner and perform ownership transfer
            let to2_addresses = to1d_payload.get_unverified_value().to2_addresses();
            let to2_addresses = get_to2_urls(to2_addresses);
            log::info!("Got TO2 addresses: {:?}", to2_addresses);

            if to2_addresses.is_empty() {
                log::trace!(
                    "No valid TO2 addresses received with rv_entry {:?}",
                    rv_entry
                );
                continue;
            }

            info!("TO2: started");
            for to2_address in to2_addresses {
                match perform_to2(devcred_location.borrow(), dc.as_ref(), &to2_address, &to1d)
                    .context("Error performing TO2 ownership protocol")
                {
                    Ok(maybe_reboot) => {
                        onboarding_performed = true;
                        if !reboot_si_required {
                            reboot_si_required = maybe_reboot;
                        }
                        break;
                    }
                    Err(e) => {
                        log::error!("{:?} with TO2 address {}", e, to2_address);
                        continue;
                    }
                }
            }
            if onboarding_performed {
                break;
            }
        }
        if onboarding_performed {
		    log::info!("TO1/TO2 were performed.");
            break;
        } else {
            log::info!("TO1/TO2 not performed; sleeping before retry.");
            sleep_between_retries(rv_entry_delay);
        }
    }

    log::info!("TO2:Completed");
    log::info!("Secure Device Onboarding DONE");
    info!("Reboot required? {reboot_si_required}");

	//Enable the following booting OS image code when necessary	
	/*info!("Booting OS image");
    let boot_status = unsafe {
        HttpBootBootIsoFromBuffer(
            G_IMAGE_BUFFER,
            G_IMAGE_SIZE,
            ptr::null(), // use default bootloader path: \EFI\BOOT\BOOTX64.EFI
        )
    };

    // If boot succeeds, firmware typically transfers control and does not return.
    // If it returns, it is a failure path, so free the buffer.
    unsafe {
        if !G_IMAGE_BUFFER.is_null() {

            let nn = NonNull::new(G_IMAGE_BUFFER as *mut u8)
                .expect("G_IMAGE_BUFFER non-null check above must hold");

            if let Err(e) = boot::free_pages(nn, G_IMAGE_PAGES) {
                bail!("free_pages failed: {:?}", e.status());
            }

            G_IMAGE_BUFFER = core::ptr::null_mut();
            G_IMAGE_SIZE = 0;
            G_IMAGE_PAGES = 0;
        }
    }

    if boot_status != Status::SUCCESS {
        bail!("HttpBootBootIsoFromBuffer failed: {:?}", boot_status);
    }*/

    // Act on reboot_si_required.
    if reboot_si_required {
        log::warn!("Rebooting per ServiceInfo request ");
        runtime::reset(ResetType::COLD, Status::SUCCESS, None);
        // unreachable
    }

    Ok(())
}
