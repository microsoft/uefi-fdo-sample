// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use uefi::CString16;
use crate::{guid, Guid};
use uefi::fs::file_system::{FileSystem, FileSystemResult};
use alloc::string::String;
use crate::proto::media::fs::SimpleFileSystem;
use uefi::boot::{self, ScopedProtocol,SearchType,HandleBuffer};
use alloc::vec::Vec;


/// Find a 'SimpleFileSystem' handle
fn find_simple_file_system() -> ScopedProtocol<SimpleFileSystem> {
    let SimpleFileSystemGUID: Guid = guid!("964e5b22-6459-11d2-8e39-00a0c969723b");
    let handles:HandleBuffer = match boot::locate_handle_buffer(SearchType::ByProtocol(&SimpleFileSystemGUID)){
        Ok(handles) => handles,
        Err(err) => {
            log::info!("Panic: Failed to get handles for `SimpleFileSystem` protocol: {:?}",err);
            panic!("Failed to get handles for `SimpleFileSystem` protocol");
        }
    };
    //log::info!("Number of handles is {}", handles.len());
    for &handle in handles.iter() {
        /*Returning a handle when getting one. Will revisit it later*/
        let sfs = boot::open_protocol_exclusive::<SimpleFileSystem>(handle)
                 .expect("Failed to get simple file system");
        return sfs;
    }
    panic!("Failed to a SimpleFileSystem handle");
}

///This function creates a  directory.
pub fn create_dir(path: &str) -> FileSystemResult<()> {
    let path: CString16 = CString16::try_from(path).unwrap();
    let fs: ScopedProtocol<SimpleFileSystem> = find_simple_file_system();
    let mut fs = FileSystem::new(fs);
    let result = fs.create_dir(path.as_ref());
    drop(fs);
    result
}

///This function reads content of a file.
pub fn read(path: &str) -> FileSystemResult<Vec<u8>> {
    let path: CString16 = CString16::try_from(path).unwrap();
    let fs: ScopedProtocol<SimpleFileSystem> = find_simple_file_system();
    let mut fs = FileSystem::new(fs);
    let data_buffer = fs.read(path.as_ref());
    drop(fs);
    return data_buffer;
}

///This function reads content of a file to a string.
pub fn read_to_string(path: &str) -> FileSystemResult<String> {
    let path: CString16 = CString16::try_from(path).unwrap();
    let fs: ScopedProtocol<SimpleFileSystem> = find_simple_file_system();
    let mut fs = FileSystem::new(fs);
    let data_buffer = fs.read_to_string(path.as_ref());
    drop(fs);
    return data_buffer;
}

///This function writes content to a file.
pub fn write(path: &str, databuf: Vec<u8>) -> FileSystemResult<()> {
    let path: CString16 = CString16::try_from(path).unwrap();
    let fs: ScopedProtocol<SimpleFileSystem> = find_simple_file_system();
    let mut fs = FileSystem::new(fs);
    let data_buffer = fs.write(path.as_ref(), &databuf);
    drop(fs);
    return data_buffer;
}

///This function removes a file.
pub fn remove_file(path: &str) -> FileSystemResult<()> {
    let path: CString16 = CString16::try_from(path).unwrap();
    let fs: ScopedProtocol<SimpleFileSystem> = find_simple_file_system();
    let mut fs = FileSystem::new(fs);
    let result = fs.remove_file(path.as_ref());
    drop(fs);
    return result;
}
