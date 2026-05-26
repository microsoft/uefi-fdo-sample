// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) Microsoft Corporation.


#![cfg(feature = "alloc")]

use core::ffi::c_void;
use core::ptr::{self, NonNull};

use uefi_raw::protocol::driver::ServiceBindingProtocol;
use uefi_raw::protocol::network::http::{
    self, HttpAccessPoint, HttpConfigData, HttpHeader, HttpMessage, HttpMethod,
    HttpProtocol, HttpRequestData, HttpRequestOrResponse, HttpResponseData,
    HttpStatusCode, HttpToken, HttpV4AccessPoint, HttpVersion,
};
use uefi_raw::table::boot::{BootServices, EventType, MemoryType, Tpl};
use uefi_raw::{Event, Handle, Ipv4Address};

use crate::boot;
use crate::Status;
use uefi::table;

/// Maximum number of request headers carried in [`HttpClient::Headers`].
pub const MAX_HEADERS: usize = 6;

/// Size of the response body buffer allocated for each transaction.
const RESP_BUF_LEN: usize = 64 * 1024;

///Http Client struct
#[derive(Debug)]
#[repr(C)]
#[allow(non_snake_case)] // names kept for ABI compatibility with existing callers
pub struct HttpClient {
    /// Request headers.
    pub Headers: [HttpHeader; MAX_HEADERS],

   /// Configuration data passed to `HttpProtocol::configure`.
    pub ConfigData: HttpConfigData,

    ///IP4 information
    pub IPv4Node: HttpV4AccessPoint,

    ///Request Data of http client
    pub RequestData: HttpRequestData,

    ///Request Message of http client
    pub RequestMessage: HttpMessage,

    ///Response Data of http client
    pub ResponseData: HttpResponseData,

    /// Incoming HTTP message (response). The `header` array is allocated by
    /// the HTTP driver and freed by this struct on the next call to
    /// [`HttpClient::send`] or on drop.
    pub ResponseMessage: HttpMessage,
}

/// Notify callback for the HTTP request event. Intentionally empty: completion
/// is detected via `HttpToken::status`, not via this callback.
pub unsafe extern "efiapi" fn httpcallback(_event: Event, _context: *mut c_void) {}

/// Notify callback for the HTTP response event. Intentionally empty: completion
/// is detected via `HttpToken::status`, not via this callback.
pub unsafe extern "efiapi" fn http_response_callback(_event: Event, _context: *mut c_void) {}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClient {
    /// Create a new, zero-initialised [`HttpClient`].
    pub fn new() -> Self {
        const EMPTY_HEADER: HttpHeader = HttpHeader {
            field_name: ptr::null_mut(),
            field_value: ptr::null_mut(),
        };

        HttpClient {
            Headers: [EMPTY_HEADER; MAX_HEADERS],

            ConfigData: HttpConfigData {
                http_version: HttpVersion::HTTP_VERSION_11,
                time_out_millisec: 30000,
                local_addr_is_ipv6: false.into(),
                access_point: HttpAccessPoint { ipv4_node: ptr::null() },
            },

            IPv4Node: HttpV4AccessPoint {
                use_default_addr: true.into(),
                local_address: Ipv4Address([0, 0, 0, 0]),
                local_subnet: Ipv4Address([0, 0, 0, 0]),
                local_port: 0,
            },

            RequestData: HttpRequestData {
                method: HttpMethod::POST,
                url: ptr::null(),
            },

            RequestMessage: HttpMessage {
                data: HttpRequestOrResponse { request: ptr::null_mut() },
                header_count: 0,
                header: ptr::null_mut(),
                body_length: 0,
                body: ptr::null_mut(),
            },

            ResponseData: HttpResponseData {
                status_code: HttpStatusCode::STATUS_UNSUPPORTED,
            },

            ResponseMessage: HttpMessage {
                data: HttpRequestOrResponse { response: ptr::null_mut() },
                header_count: 0,
                header: ptr::null_mut(),
                body_length: 0,
                body: ptr::null_mut(),
            },
        }
    }

    /// Free any header array allocated by the HTTP driver on a previous
    /// transaction.
    fn free_response_headers(&mut self) {
        if !self.ResponseMessage.header.is_null() {
            if let Some(p) = NonNull::new(self.ResponseMessage.header as *mut u8) {
                let _ = unsafe { boot::free_pool(p) };
            }
            self.ResponseMessage.header = ptr::null_mut();
            self.ResponseMessage.header_count = 0;
        }
    }

    /// Free the previously-allocated response body buffer, if any.
    fn free_response_body(&mut self) {
        if !self.ResponseMessage.body.is_null() {
            if let Some(p) = NonNull::new(self.ResponseMessage.body as *mut u8) {
                let _ = unsafe { boot::free_pool(p) };
            }
            self.ResponseMessage.body = ptr::null_mut();
            self.ResponseMessage.body_length = 0;
        }
    }

    /// Send the configured HTTP request and wait for the response.
    pub fn send(&mut self) -> Status {
        // Free leftover driver- and self-allocated buffers from any prior call.
        self.free_response_headers();
        self.free_response_body();

        let st_uefiraw = table::system_table_raw_panicking();
        let st = unsafe { st_uefiraw.as_ref() };
        let bt = NonNull::new(st.boot_services).expect("boot services are not active");
        let bt = unsafe { bt.as_ref() };

        // ---- Locate the HTTP service binding protocol ----
        let mut sb_ptr: *mut ServiceBindingProtocol = ptr::null_mut();
        let status = unsafe {
            (bt.locate_protocol)(
                &http::HttpProtocol::SERVICE_BINDING_GUID,
                ptr::null_mut(),
                &mut sb_ptr as *mut _ as *mut *mut c_void,
            )
        };
        if status != Status::SUCCESS {
            log::info!("Failed to locate_protocol(): {status}");
            return status;
        }

        // ---- Create a child handle and bind the HTTP protocol ----
        let mut child_handle: Handle = ptr::null_mut();
        let status = unsafe {
            ((*sb_ptr).create_child)(sb_ptr, &mut child_handle as *mut _ as *mut *mut c_void)
        };
        if status != Status::SUCCESS {
            log::info!("Failed to create_child(): {status}");
            return status;
        }

        // From here on we need to destroy the child on every error path.
        let cleanup_child = |sb_ptr: *mut ServiceBindingProtocol, child: Handle| unsafe {
            let s = ((*sb_ptr).destroy_child)(sb_ptr, child);
            if s != Status::SUCCESS {
                log::info!("destroy_child() failed: {s}");
            }
        };

        let close_event = |bt: &BootServices, ev: Event| unsafe {
            if !ev.is_null() {
                let _ = (bt.close_event)(ev);
            }
        };

        let mut http_ptr: *mut HttpProtocol = ptr::null_mut();
        let status = unsafe {
            (bt.handle_protocol)(
                child_handle,
                &http::HttpProtocol::GUID,
                &mut http_ptr as *mut _ as *mut *mut c_void,
            )
        };
        if status != Status::SUCCESS {
            log::info!("Failed to handle_protocol(): {status}");
            cleanup_child(sb_ptr, child_handle);
            return status;
        }

        let status = unsafe { ((*http_ptr).configure)(http_ptr, &self.ConfigData) };
        // Per spec, ALREADY_STARTED is allowed: the handle is already configured.
        if status != Status::SUCCESS && status != Status::ALREADY_STARTED {
            log::info!("Failed to configure(): {status}");
            cleanup_child(sb_ptr, child_handle);
            return status;
        }

        // ---- Build the request token & event ----
        // `status` MUST be initialized to NOT_READY: the HTTP driver only
        // overwrites it on completion, and the wait loop below polls it.
        let mut request_token = HttpToken {
            event: ptr::null_mut(),
            status: Status::NOT_READY,
            message: &mut self.RequestMessage as *mut HttpMessage,
        };

        let req_cb: Option<unsafe extern "efiapi" fn(Event, *mut c_void)> = Some(httpcallback);
        let status = unsafe {
            (bt.create_event)(
                EventType::NOTIFY_SIGNAL,
                Tpl::CALLBACK,
                req_cb,
                ptr::null_mut(),
                &mut request_token.event,
            )
        };
        if status != Status::SUCCESS {
            log::info!("create_event() (request) failed: {status}");
            cleanup_child(sb_ptr, child_handle);
            return status;
        }

        // ---- Submit the request and poll until the token completes ----
        let status = unsafe { ((*http_ptr).request)(http_ptr, &mut request_token) };
        if status != Status::SUCCESS {
            log::info!("request(): {status}");
            close_event(bt, request_token.event);
            cleanup_child(sb_ptr, child_handle);
            return status;
        }

        while request_token.status == Status::NOT_READY {
            let s = unsafe { ((*http_ptr).poll)(http_ptr) };
            // `EFI_NOT_READY` from Poll() simply means "no network work to do
            // this tick"; keep polling. Any other non-success is a real error.
            if s != Status::SUCCESS && s != Status::NOT_READY {
                log::info!("http request: poll() failed: {s}");
                unsafe { let _ = ((*http_ptr).cancel)(http_ptr, &mut request_token); }
                close_event(bt, request_token.event);
                cleanup_child(sb_ptr, child_handle);
                return s;
            }
        }

        if request_token.status != Status::SUCCESS {
            log::info!("HTTP request failed: {}", request_token.status);
            let final_status = request_token.status;
            close_event(bt, request_token.event);
            cleanup_child(sb_ptr, child_handle);
            return final_status;
        }

        // ---- Allocate a response body buffer ----
        let buf_nn = match boot::allocate_pool(MemoryType::BOOT_SERVICES_DATA, RESP_BUF_LEN) {
            Ok(p) => p,
            Err(e) => {
                log::info!("Failed to allocate response buffer: {:?}", e);
                close_event(bt, request_token.event);
                cleanup_child(sb_ptr, child_handle);
                return Status::OUT_OF_RESOURCES;
            }
        };
        let buf_ptr = buf_nn.as_ptr();

        self.ResponseMessage.data.response = &mut self.ResponseData;
        self.ResponseMessage.header_count = 0;
        self.ResponseMessage.header = ptr::null_mut();
        self.ResponseMessage.body_length = RESP_BUF_LEN;
        self.ResponseMessage.body = buf_ptr as *mut c_void;

        // Same NOT_READY initialization rationale as for the request token.
        let mut response_token = HttpToken {
            event: ptr::null_mut(),
            status: Status::NOT_READY,
            message: &mut self.ResponseMessage as *mut HttpMessage,
        };

        let resp_cb: Option<unsafe extern "efiapi" fn(Event, *mut c_void)> =
            Some(http_response_callback);
        let status = unsafe {
            (bt.create_event)(
                EventType::NOTIFY_SIGNAL,
                Tpl::CALLBACK,
                resp_cb,
                ptr::null_mut(),
                &mut response_token.event,
            )
        };
        if status != Status::SUCCESS {
            log::info!("create_event() (response) failed: {status}");
            unsafe { let _ = boot::free_pool(buf_nn); }
            self.ResponseMessage.body = ptr::null_mut();
            self.ResponseMessage.body_length = 0;
            close_event(bt, request_token.event);
            cleanup_child(sb_ptr, child_handle);
            return status;
        }

        // ---- Submit the response wait and poll until the token completes ----
        let status = unsafe { ((*http_ptr).response)(http_ptr, &mut response_token) };
        if status != Status::SUCCESS {
            log::info!("response(): {status}");
            close_event(bt, response_token.event);
            unsafe { let _ = boot::free_pool(buf_nn); }
            self.ResponseMessage.body = ptr::null_mut();
            self.ResponseMessage.body_length = 0;
            close_event(bt, request_token.event);
            cleanup_child(sb_ptr, child_handle);
            return status;
        }

        while response_token.status == Status::NOT_READY {
            let s = unsafe { ((*http_ptr).poll)(http_ptr) };
            if s != Status::SUCCESS && s != Status::NOT_READY {
                log::info!("http response: poll() failed: {s}");
                unsafe { let _ = ((*http_ptr).cancel)(http_ptr, &mut response_token); }
                close_event(bt, response_token.event);
                unsafe { let _ = boot::free_pool(buf_nn); }
                self.ResponseMessage.body = ptr::null_mut();
                self.ResponseMessage.body_length = 0;
                close_event(bt, request_token.event);
                cleanup_child(sb_ptr, child_handle);
                return s;
            }
        }

        if response_token.status != Status::SUCCESS {
            log::info!("HTTP response failed: {}", response_token.status);
            let final_status = response_token.status;
            close_event(bt, response_token.event);
            unsafe { let _ = boot::free_pool(buf_nn); }
            self.ResponseMessage.body = ptr::null_mut();
            self.ResponseMessage.body_length = 0;
            close_event(bt, request_token.event);
            cleanup_child(sb_ptr, child_handle);
            return final_status;
        }

        // Sanity: warn if the body filled the entire buffer (likely truncated).
        if self.ResponseMessage.body_length == RESP_BUF_LEN {
            log::warn!(
                "HTTP response body filled the {RESP_BUF_LEN}-byte buffer; \
                 it may be truncated."
            );
        }

        // ---- Success: tear down the events and child handle ----
        // NOTE: `buf_nn` (response body) is intentionally *not* freed here,
        // as the caller (`client.rs`) reads from `ResponseMessage.body` after
        // `send()` returns. It will be freed at the start of the next
        // `send()` call (via `free_response_body`) or in `Drop`.
        close_event(bt, response_token.event);
        close_event(bt, request_token.event);

        let s = unsafe { ((*sb_ptr).destroy_child)(sb_ptr, child_handle) };
        if s != Status::SUCCESS {
            log::info!("Failed to destroy http child: {s}");
            return s;
        }

        Status::SUCCESS
    }
}

impl Drop for HttpClient {
    fn drop(&mut self) {
        // Free the response header array allocated by the HTTP driver, and
        // the response body buffer allocated by `send()`.
        self.free_response_headers();
        self.free_response_body();

    }
}