use core::ffi::c_long;
use core::ffi::c_int;
use core::ffi::c_ulonglong;
use core::ffi::c_ulong;
use core::ffi::c_uint;
use core::ffi::c_void;
use core::ffi::c_char;
use core::ffi::c_uchar;

use super::*;

pub enum EVP_PKEY {}

cfg_if! {
    if #[cfg(ossl300)] {
        pub enum EVP_SIGNATURE {}
    }
}
