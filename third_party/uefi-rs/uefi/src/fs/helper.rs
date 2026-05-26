// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) Microsoft Corporation.

//! Convenience wrappers around [`uefi::fs::FileSystem`] that target the
//! `SimpleFileSystem` the running EFI image was loaded from.

#![cfg(feature = "alloc")]

use alloc::string::String;
use alloc::vec::Vec;

use uefi::boot::{self, ScopedProtocol};
use uefi::fs::{
    Error as FsError, FileSystem, FileSystemResult, IoError, IoErrorContext, PathBuf,
};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::{CString16, Status};

/// Open the `SimpleFileSystem` that the currently-running EFI image was
/// loaded from.
fn image_file_system() -> FileSystemResult<ScopedProtocol<SimpleFileSystem>> {
    boot::get_image_file_system(boot::image_handle()).map_err(|err| {
        log::info!(
            "helper: get_image_file_system() failed: {:?}",
            err.status()
        );
        FsError::Io(IoError {
            path: PathBuf::new(),
            context: IoErrorContext::OpenError,
            uefi_error: err,
        })
    })
}

/// Convert a `&str` path to a [`CString16`], mapping conversion errors
/// to a [`FileSystemResult`] error
fn to_cstring16(path: &str) -> FileSystemResult<CString16> {
    CString16::try_from(path).map_err(|_| {
        log::info!("helper: invalid UCS-2 characters in path: {path:?}");
        FsError::Io(IoError {
            path: PathBuf::new(),
            context: IoErrorContext::OpenError,
            uefi_error: Status::INVALID_PARAMETER.into(),
        })
    })
}

/// Create a directory at `path` on the image's filesystem.
pub fn create_dir(path: &str) -> FileSystemResult<()> {
<<<<<<< HEAD
    let path = to_cstring16(path)?;
    let sfs = image_file_system()?;
    FileSystem::new(sfs).create_dir(path.as_ref())
=======
    let path: CString16 = CString16::try_from(path).unwrap();
    let fs: ScopedProtocol<SimpleFileSystem> = find_simple_file_system();
    let mut fs = FileSystem::new(fs);
    let result = fs.create_dir(path.as_ref());
    drop(fs);
    result
>>>>>>> 5c23e23d92ac5a7cea490fc474202b868c7a2573
}

/// Read the entire contents of `path` into a byte vector.
pub fn read(path: &str) -> FileSystemResult<Vec<u8>> {
    let path = to_cstring16(path)?;
    let sfs = image_file_system()?;
    FileSystem::new(sfs).read(path.as_ref())
}

/// Read the entire contents of `path` as a UTF-8 string.
pub fn read_to_string(path: &str) -> FileSystemResult<String> {
    let path = to_cstring16(path)?;
    let sfs = image_file_system()?;
    FileSystem::new(sfs).read_to_string(path.as_ref())
}

/// Write `databuf` to `path`, replacing existing contents.
pub fn write(path: &str, databuf: Vec<u8>) -> FileSystemResult<()> {
    let path = to_cstring16(path)?;
    let sfs = image_file_system()?;
    FileSystem::new(sfs).write(path.as_ref(), &databuf)
}

/// Remove the file at `path`.
pub fn remove_file(path: &str) -> FileSystemResult<()> {
<<<<<<< HEAD
    let path = to_cstring16(path)?;
    let sfs = image_file_system()?;
    FileSystem::new(sfs).remove_file(path.as_ref())
=======
    let path: CString16 = CString16::try_from(path).unwrap();
    let fs: ScopedProtocol<SimpleFileSystem> = find_simple_file_system();
    let mut fs = FileSystem::new(fs);
    let result = fs.remove_file(path.as_ref());
    drop(fs);
    return result;
>>>>>>> 5c23e23d92ac5a7cea490fc474202b868c7a2573
}
