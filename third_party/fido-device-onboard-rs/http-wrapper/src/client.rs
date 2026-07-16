use core::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use aws_nitro_enclaves_cose::error::CoseError;
use fdo_data_formats::{
    constants::MessageType,
    messages::{v11::ErrorMessage, ClientMessage, EncryptionRequirement, Message, ServerMessage},
    ProtocolVersion, Serializable,
};

use uefi::proto::network::http_client as http;
use uefi::Status;
use uefi_raw::protocol::network::http::{
    HttpHeader, HttpMethod, HttpRequestData, HttpStatusCode, HttpVersion,
};
use uefi_raw::Char16;

use core::ffi::{c_void, CStr};
use core::{ptr, slice};

use crate::EncryptionKeys;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("Cryptographic error encrypting/decrypting")]
    Crypto(#[from] CoseError),
    #[error("Error parsing or generating request")]
    Parse(#[from] fdo_data_formats::messages::ParseError),
    #[error("Data format error: {0}")]
    DataFormat(#[from] fdo_data_formats::Error),
    #[error("Missing message type in response")]
    MissingMessageType,
    #[error("Invalid message type {0} encountered")]
    InvalidMessageType(String),
    #[error("Invalid message type {0:?} encountered, expected {1:?}")]
    InvalidMessage(MessageType, MessageType),
    #[error("Error returned by server: {0:?}")]
    Error(ErrorMessage),
    #[error("Request message encryption requirement not met: {0:?}")]
    RequestEncryptionNotSatisfied(EncryptionRequirement),
    #[error("Response message encryption requirement not met: {0:?}")]
    ResponseEncryptionNotSatisfied(EncryptionRequirement),
    #[error("Programming error: invalid message sequence for request")]
    InvalidSequenceRequest,
    #[error("Programming error: invalid message sequence for expected response")]
    InvalidSequenceResponse,
    #[error("URL parse error: {0:?}")]
    UrlParseError(#[from] url::ParseError),
    #[error("The URL {0:?} is not valid: {1:?}")]
    InvalidUrl(String, &'static str),

    // ---- Variants for the UEFI transport ----
    #[error("UEFI HTTP transport error: {0}")]
    Uefi(String),
    #[error("Server returned an empty response body")]
    EmptyResponse,
    #[error("Too many HTTP headers: {count} (UEFI client supports at most {max})")]
    TooManyHeaders { count: usize, max: usize },
}

pub type RequestResult<MT> = Result<MT, Error>;

#[derive(Debug, Serialize, Deserialize)]
pub enum JsonAuthentication {
    None,
    BearerToken {
        token: String,
    },
    ClientCertificate {
        client_certificate: Vec<u8>,
        password: String,
    },
}


#[derive(Debug)]
pub struct ServiceClient {
    protocol_version: ProtocolVersion,
    base_url: String,
    client: http::HttpClient,
    authorization_token: Option<String>,
    encryption_keys: EncryptionKeys,
    last_message_type: Option<MessageType>,
    non_interoperable_kdf_required: Option<bool>,
}

/// Build a NUL-terminated, owned UTF-8 buffer from `bytes`.
///
/// The UEFI HTTP protocol requires NUL-terminated `Char8*` strings for header
/// names and values. We keep these `Vec`s alive on the stack for the entire
/// `send_request` call and pass raw pointers into `HttpClient`; the pointers
/// must be invalidated *before* the `Vec`s drop.
fn cstr_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len() + 1);
    v.extend_from_slice(bytes);
    v.push(0);
    v
}

/// Convert a raw `message-type` header byte into a [`MessageType`] variant.
///
/// `fdo_data_formats` *does* declare `impl TryFrom<u8> for MessageType`, but
/// it is gated behind `#[cfg(target_os = "linux")]` (and its body even calls
/// a non-existent `MessageType::from_u8`), so the trait is unavailable on
/// the `x86_64-unknown-uefi` target. We do the mapping locally here.
///
/// Returns `None` for any unknown byte. Callers should surface that as
/// [`Error::InvalidMessageType`] so an unexpected message is reported as a
/// protocol error rather than being silently aliased to [`MessageType::Error`].
fn message_type_from_u8(v: u8) -> Option<MessageType> {
    Some(match v {
        // Device Initialization
        10  => MessageType::DIAppStart,
        11  => MessageType::DISetCredentials,
        12  => MessageType::DISetHMAC,
        13  => MessageType::DIDone,
        // Transfer Ownership protocol 0
        20  => MessageType::TO0Hello,
        21  => MessageType::TO0HelloAck,
        22  => MessageType::TO0OwnerSign,
        23  => MessageType::TO0AcceptOwner,
        // Transfer Ownership protocol 1
        30  => MessageType::TO1HelloRV,
        31  => MessageType::TO1HelloRVAck,
        32  => MessageType::TO1ProveToRV,
        33  => MessageType::TO1RVRedirect,
        // Transfer Ownership protocol 2
        60  => MessageType::TO2HelloDevice,
        61  => MessageType::TO2ProveOVHdr,
        62  => MessageType::TO2GetOVNextEntry,
        63  => MessageType::TO2OVNextEntry,
        64  => MessageType::TO2ProveDevice,
        65  => MessageType::TO2SetupDevice,
        66  => MessageType::TO2DeviceServiceInfoReady,
        67  => MessageType::TO2OwnerServiceInfoReady,
        68  => MessageType::TO2DeviceServiceInfo,
        69  => MessageType::TO2OwnerServiceInfo,
        70  => MessageType::TO2Done,
        71  => MessageType::TO2Done2,
        // DIUN
        210 => MessageType::DIUNConnect,
        211 => MessageType::DIUNAccept,
        212 => MessageType::DIUNRequestKeyParameters,
        213 => MessageType::DIUNProvideKeyParameters,
        214 => MessageType::DIUNProvideKey,
        215 => MessageType::DIUNDone,
        // Error sentinel
        255 => MessageType::Error,
        // Anything else: surface as InvalidMessageType, not as Error.
        _ => return None,
    })
}

impl ServiceClient {
    pub fn new(protocol_version: ProtocolVersion, base_url: &str) -> Self {
        ServiceClient {
            protocol_version,
            base_url: base_url.trim_end_matches('/').to_string(),
            client: http::HttpClient::new(),
            authorization_token: None,
            encryption_keys: EncryptionKeys::unencrypted(),
            last_message_type: None,
            non_interoperable_kdf_required: None,
        }
    }

    pub fn non_interoperable_kdf_required(&self) -> Option<bool> {
        self.non_interoperable_kdf_required
    }

    pub fn send_request<OM, SM>(
        &mut self,
        to_send: OM,
        new_keys: Option<EncryptionKeys>,
    ) -> RequestResult<SM>
    where
        OM: Message + ClientMessage,
        SM: Message + ServerMessage,
    {
        // -----------------------------------------------------------------
        // 1. Sequence + encryption-requirement checks (unchanged from upstream).
        // -----------------------------------------------------------------
        if !OM::is_valid_previous_message(self.last_message_type) {
            return Err(Error::InvalidSequenceRequest);
        }
        if !SM::is_valid_previous_message(Some(OM::message_type())) {
            return Err(Error::InvalidSequenceResponse);
        }
        self.last_message_type = Some(SM::message_type());

        if let Some(req_enc_requirement) = OM::encryption_requirement() {
            if req_enc_requirement == EncryptionRequirement::MustBeEncrypted
                && self.encryption_keys.is_none()
            {
                return Err(Error::RequestEncryptionNotSatisfied(req_enc_requirement));
            }
            if req_enc_requirement == EncryptionRequirement::MustNotBeEncrypted
                && self.encryption_keys.is_some()
            {
                return Err(Error::RequestEncryptionNotSatisfied(req_enc_requirement));
            }
        }
        if let Some(resp_enc_requirement) = SM::encryption_requirement() {
            let is_response_encrypted = self.encryption_keys.is_some() || new_keys.is_some();
            if resp_enc_requirement == EncryptionRequirement::MustBeEncrypted
                && !is_response_encrypted
            {
                return Err(Error::ResponseEncryptionNotSatisfied(resp_enc_requirement));
            }
            if resp_enc_requirement == EncryptionRequirement::MustNotBeEncrypted
                && is_response_encrypted
            {
                return Err(Error::ResponseEncryptionNotSatisfied(resp_enc_requirement));
            }
        }

        // -----------------------------------------------------------------
        // 2. Serialize + (optionally) encrypt the body.
        // -----------------------------------------------------------------
        let serialized = to_send.serialize_data()?;
        let mut body_buf: Vec<u8> = self.encryption_keys.encrypt(&serialized)?;
        log::trace!("Sending message: {}", hex::encode(&body_buf));

        // The full URL (including scheme `http://` or `https://`) is passed as
        // CHAR16* to the UEFI HTTP driver, which parses the scheme and selects
        // the appropriate transport (HTTP or HTTPS) automatically.
        let url = format!(
            "{}/fdo/{}/msg/{}",
            &self.base_url,
            self.protocol_version,
            OM::message_type() as u8
        );

        // -----------------------------------------------------------------
        // 3. Build owned buffers. They MUST live until *after* `HttpClient::send`
        //    returns and we have nulled the corresponding pointers in `self.client`.
        // -----------------------------------------------------------------

        // URL as NUL-terminated UTF-16 (CHAR16*).
        let mut url_utf16: Vec<u16> = url.encode_utf16().chain(core::iter::once(0)).collect();

        // Compute the `Host:` header value. Strip scheme, then any path.
        let host = self
            .base_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();

        // Only advertise the non-interop KDF when the build actually requires it.
        let send_kdf_header = !fdo_data_formats::interoperable_kdf_available();
        let body_len_str = body_buf.len().to_string();

        let mut headers_owned: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(http::MAX_HEADERS);
        headers_owned.push((cstr_bytes(b"Content-Type"), cstr_bytes(b"application/cbor")));
        if let Some(tok) = self.authorization_token.as_deref() {
            headers_owned.push((cstr_bytes(b"Authorization"), cstr_bytes(tok.as_bytes())));
        }
        headers_owned.push((cstr_bytes(b"Accept"), cstr_bytes(b"*/*")));
        headers_owned.push((cstr_bytes(b"Host"), cstr_bytes(host.as_bytes())));
        if send_kdf_header {
            headers_owned.push((
                cstr_bytes(b"X-Non-Interoperable-KDF"),
                cstr_bytes(b"true"),
            ));
        }
        headers_owned.push((
            cstr_bytes(b"Content-Length"),
            cstr_bytes(body_len_str.as_bytes()),
        ));

        if headers_owned.len() > http::MAX_HEADERS {
            return Err(Error::TooManyHeaders {
                count: headers_owned.len(),
                max: http::MAX_HEADERS,
            });
        }

        // -----------------------------------------------------------------
        // 4. Wire pointers into `self.client`. NO `boot::allocate_pool` calls.
        // -----------------------------------------------------------------
        // ConfigData / IPv4Node defaults are set by `HttpClient::new()`; we
        // only set the things `new()` cannot know about.
        self.client.ConfigData.access_point.ipv4_node = &self.client.IPv4Node;
        self.client.ConfigData.http_version = HttpVersion::HTTP_VERSION_11;
        self.client.ConfigData.time_out_millisec = 5000;
        self.client.ConfigData.local_addr_is_ipv6 = false.into();

        self.client.RequestData.method = HttpMethod::POST;
        self.client.RequestData.url = url_utf16.as_mut_ptr() as *mut Char16;

        // Reset all 6 header slots so any stale pointers from a prior request
        // (when `header_count` was higher) cannot accidentally be re-read.
        for h in self.client.Headers.iter_mut() {
            h.field_name = ptr::null_mut();
            h.field_value = ptr::null_mut();
        }
        for (i, (name, value)) in headers_owned.iter_mut().enumerate() {
            self.client.Headers[i].field_name = name.as_mut_ptr();
            self.client.Headers[i].field_value = value.as_mut_ptr();
        }

        self.client.RequestMessage.data.request =
            &mut self.client.RequestData as *mut HttpRequestData;
        self.client.RequestMessage.header = self.client.Headers.as_mut_ptr() as *mut HttpHeader;
        self.client.RequestMessage.header_count = headers_owned.len();
        self.client.RequestMessage.body_length = body_buf.len();
        self.client.RequestMessage.body = body_buf.as_mut_ptr() as *mut c_void;

        if let Some(new_keys) = new_keys {
            self.encryption_keys = new_keys;
        }

        // -----------------------------------------------------------------
        // 5. Send and IMMEDIATELY null the request-side pointers so that the
        //    impending drop of `url_utf16`, `headers_owned`, `body_buf` cannot
        //    leave dangling pointers inside `self.client` for a later call.
        // -----------------------------------------------------------------
        let send_status = http::HttpClient::send(&mut self.client);

        self.client.RequestData.url = ptr::null();
        self.client.RequestMessage.body = ptr::null_mut();
        self.client.RequestMessage.body_length = 0;
        self.client.RequestMessage.header = ptr::null_mut();
        self.client.RequestMessage.header_count = 0;
        for h in self.client.Headers.iter_mut() {
            h.field_name = ptr::null_mut();
            h.field_value = ptr::null_mut();
        }

        if send_status != Status::SUCCESS {
            return Err(Error::Uefi(format!(
                "HttpClient::send failed: {send_status}"
            )));
        }

        // -----------------------------------------------------------------
        // 6. Parse response headers (message-type, authorization, KDF flag).
        // -----------------------------------------------------------------
        let mut msgtype_opt: Option<MessageType> = None;
        let mut bad_msgtype: Option<String> = None;

        for i in 0..self.client.ResponseMessage.header_count {
            // The driver-allocated header array lives until the next `send()`.
            let h = unsafe { &*self.client.ResponseMessage.header.add(i) };
            if h.field_name.is_null() || h.field_value.is_null() {
                continue;
            }
            // Skip non-UTF-8 fields rather than panicking with `todo!()`.
            let name = match unsafe { CStr::from_ptr(h.field_name.cast()) }.to_str() {
                Ok(s) => s,
                Err(_) => continue,
            };
            let value = match unsafe { CStr::from_ptr(h.field_value.cast()) }.to_str() {
                Ok(s) => s,
                Err(_) => continue,
            };

            if name.eq_ignore_ascii_case("message-type") && msgtype_opt.is_none() {
                // `MessageType: TryFrom<u8>` is `cfg(target_os = "linux")`-gated
                // in `fdo-data-formats`, so it isn't available on the UEFI
                // target. Use the local `message_type_from_u8` helper instead.
                match u8::from_str(value).ok().and_then(message_type_from_u8) {
                    Some(mt) => msgtype_opt = Some(mt),
                    None => bad_msgtype = Some(value.to_string()),
                }
            } else if name.eq_ignore_ascii_case("authorization") {
                self.authorization_token = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("X-Non-Interoperable-KDF")
                && self.non_interoperable_kdf_required.is_none()
            {
                self.non_interoperable_kdf_required = Some(value.eq_ignore_ascii_case("true"));
            }
        }
        // Negotiate "interoperable" once, on the first response that did not
        // carry the header. Matches the upstream `is_none()` gate.
        if self.non_interoperable_kdf_required.is_none() {
            self.non_interoperable_kdf_required = Some(false);
        }
        log::trace!(
            "Determined whether non-interoperable KDF is required: {:?}",
            self.non_interoperable_kdf_required
        );

        if let Some(bad) = bad_msgtype {
            return Err(Error::InvalidMessageType(bad));
        }

        // -----------------------------------------------------------------
        // 7. Map (status, msgtype) -> is_success per upstream rules.
        //    - 2xx + no message-type  -> MissingMessageType
        //    - non-2xx + no msgtype   -> treat as Error
        // -----------------------------------------------------------------
        let is_ok = self.client.ResponseData.status_code == HttpStatusCode::STATUS_200_OK;
        let msgtype = match (msgtype_opt, is_ok) {
            (Some(mt), _) => mt,
            (None, true) => return Err(Error::MissingMessageType),
            (None, false) => MessageType::Error,
        };
        let is_success = if is_ok {
            if msgtype != SM::message_type() {
                return Err(Error::InvalidMessage(msgtype, SM::message_type()));
            }
            true
        } else {
            if msgtype != ErrorMessage::message_type() {
                return Err(Error::InvalidMessage(msgtype, ErrorMessage::message_type()));
            }
            false
        };

        // -----------------------------------------------------------------
        // 8. Read response body. The buffer is owned by `HttpClient` and is
        //    valid until the next `send()` (or `Drop`).
        // -----------------------------------------------------------------
        if self.client.ResponseMessage.body.is_null()
            || self.client.ResponseMessage.body_length == 0
        {
            return Err(Error::EmptyResponse);
        }
        let resp = unsafe {
            slice::from_raw_parts(
                self.client.ResponseMessage.body as *const u8,
                self.client.ResponseMessage.body_length,
            )
        };
        //log::trace!("Received: {}", hex::encode(resp));

        if is_success {
            let plain = self.encryption_keys.decrypt(resp)?;
            Ok(SM::deserialize_data(&plain)?)
        } else {
            Err(Error::Error(ErrorMessage::deserialize_data(resp)?))
        }
    }
}
