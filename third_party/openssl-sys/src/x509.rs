use core::ffi::c_long;
use core::ffi::c_int;
use core::ffi::c_ulonglong;
use core::ffi::c_ulong;
use core::ffi::c_uint;
use core::ffi::c_void;
use core::ffi::c_char;
use core::ffi::c_uchar;

pub const X509_FILETYPE_PEM: c_int = 1;
pub const X509_FILETYPE_ASN1: c_int = 2;
pub const X509_FILETYPE_DEFAULT: c_int = 3;

pub const ASN1_R_HEADER_TOO_LONG: c_int = 123;
