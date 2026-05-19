extern crate std;

use crate::Error;
use std::io;
use core::convert::TryFrom;

impl From<Error> for io::Error {
    fn from(err: Error) -> Self {
        match err.raw_os_error() {
            Some(errno) => match usize::try_from(errno) {
                Ok(errno_usize) => io::Error::from_raw_os_error(errno_usize),
                Err(_) => io::Error::new(io::ErrorKind::InvalidInput, err),
            },
            None => io::Error::new(io::ErrorKind::Other, err),
        }
    }
}

impl std::error::Error for Error {}
