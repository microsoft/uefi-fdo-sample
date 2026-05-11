use anyhow::{anyhow, Context, Result};

extern crate alloc;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use fdo_data_formats::{devicecredential::FileDeviceCredential, DeviceCredential, Serializable};

// Filesystem backend imports
#[cfg(uefi_filesystem)]
use uefi::fs::helper as fs;

// UEFI-variable backend imports (only needed when filesystem is OFF)
#[cfg(not(uefi_filesystem))]
use uefi::{cstr16, guid, runtime, CStr16};
#[cfg(not(uefi_filesystem))]
use uefi::runtime::{VariableAttributes, VariableVendor};

#[cfg(not(uefi_filesystem))]
pub const ONBOARD_DEVINFO_GUID: &VariableVendor =
    &VariableVendor(guid!("d5860f66-c17f-11f0-91d9-00155d901004"));
#[cfg(not(uefi_filesystem))]
pub const ONBOARD_DEVINFO_VAR: &CStr16 = cstr16!("OnboardDevInfo");
#[cfg(not(uefi_filesystem))]
pub const ONBOARD_DEVINFO_VARATTR: VariableAttributes = VariableAttributes::NON_VOLATILE
                                   .union(VariableAttributes::BOOTSERVICE_ACCESS)
                                   .union(VariableAttributes::RUNTIME_ACCESS);

pub fn find() -> Option<Result<Box<dyn UsableDeviceCredentialLocation>>> {
    let device_credential_locations: &[Box<dyn DeviceCredentialLocation>] = &[
        #[cfg(uefi_filesystem)]
        Box::new(DeviceCredentialBackend {
            path: "\\fdo_config\\device-credentials".to_string(),
            deactivation_method: DeactivationMethod::Deactivate,
        }),
        #[cfg(not(uefi_filesystem))]
        Box::new(DeviceCredentialBackend {
            deactivation_method: DeactivationMethod::Deactivate,
        }),
    ];

    for devcredloc in device_credential_locations {
        if let Some(v) = devcredloc.resolve() {
            return Some(v);
        }
    }

    None
}

#[derive(Debug, Clone, Copy)]
enum DeactivationMethod {
    None,
    Delete,
    Deactivate,
}

pub trait DeviceCredentialLocation: core::fmt::Debug {
    fn resolve(&self) -> Option<Result<Box<dyn UsableDeviceCredentialLocation>>>;
}

pub trait UsableDeviceCredentialLocation: DeviceCredentialLocation {
    fn read(&self) -> Result<Box<dyn DeviceCredential>>;
    fn deactivate(&self) -> Result<()>;
}

#[derive(Debug, Clone)]
struct DeviceCredentialBackend {
    #[cfg(uefi_filesystem)]
    path: String,
    deactivation_method: DeactivationMethod,
}

impl DeviceCredentialLocation for DeviceCredentialBackend {
    fn resolve(&self) -> Option<Result<Box<dyn UsableDeviceCredentialLocation>>> {
        // Only "resolve" if the credential source actually exists.

        #[cfg(uefi_filesystem)]
        {
            // Cheap existence check: attempt read; if missing -> None, else Ok(self)
            match fs::read(&self.path) {
                Ok(_) => Some(Ok(Box::new(self.clone()))),
                Err(_) => None,
            }
        }

        #[cfg(not(uefi_filesystem))]
        {
            // If the variable isn't present, treat as "not resolved".
            match runtime::get_variable_boxed(ONBOARD_DEVINFO_VAR, ONBOARD_DEVINFO_GUID) {
                Ok((_data, _attrs)) => Some(Ok(Box::new(self.clone()))),
                Err(_) => None,
            }
        }
    }
}

impl UsableDeviceCredentialLocation for DeviceCredentialBackend {
    fn read(&self) -> Result<Box<dyn DeviceCredential>> {
        let contents = self.load_raw()?;

        let fdc = FileDeviceCredential::deserialize_data(&contents)
            .map_err(|e| anyhow!("{:?}", e))
            .with_context(|| {
                format!("Error parsing device credential from {}", self.source_desc())
            })?;

        Ok(Box::new(fdc))
    }

    fn deactivate(&self) -> Result<()> {
        match self.deactivation_method {
            DeactivationMethod::None => Ok(()),
            DeactivationMethod::Delete => {
                #[cfg(uefi_filesystem)]
                {
                    fs::remove_file(&self.path).with_context(|| {
                        format!("Failed to delete device credential {}", self.source_desc())
                    })?;
                    Ok(())
                }

                #[cfg(not(uefi_filesystem))]
                {
                    runtime::delete_variable(ONBOARD_DEVINFO_VAR, ONBOARD_DEVINFO_GUID)
                        .map_err(|e| {
                            anyhow!(
                                "Failed to delete device credential {}: {:?}",
                                self.source_desc(),
                                e
                            )
                        })?;
                    Ok(())
                }
            }
            DeactivationMethod::Deactivate => self.perform_deactivation(),
        }
    }
}

impl DeviceCredentialBackend {
    fn source_desc(&self) -> String {
        #[cfg(uefi_filesystem)]
        {
            format!("file {}", self.path)
        }
        #[cfg(not(uefi_filesystem))]
        {
            format!(
                "UEFI variable {} ({:?})",
                ONBOARD_DEVINFO_VAR.to_string(),
                ONBOARD_DEVINFO_GUID
            )
        }
    }

    fn load_raw(&self) -> Result<Vec<u8>> {
        #[cfg(uefi_filesystem)]
        {
            fs::read(&self.path).with_context(|| {
                format!("Failed to read device credential from {}", self.source_desc())
            })
        }

        #[cfg(not(uefi_filesystem))]
        {
            let (u8data, _attrs) =
                runtime::get_variable_boxed(ONBOARD_DEVINFO_VAR, ONBOARD_DEVINFO_GUID).map_err(
                    |e| {
                        anyhow!(
                            "Failed to read device credential from {}: {:?}",
                            self.source_desc(),
                            e
                        )
                    },
                )?;
            Ok(u8data.to_vec())
        }
    }

    fn store_raw(&self, new_contents: Vec<u8>) -> Result<()> {
        #[cfg(uefi_filesystem)]
        {
            fs::write(&self.path, new_contents).with_context(|| {
                format!("Failed to write device credential to {}", self.source_desc())
            })?;
            Ok(())
        }

        #[cfg(not(uefi_filesystem))]
        {
            let u8data: &[u8] = new_contents.as_slice();
            runtime::set_variable(
                ONBOARD_DEVINFO_VAR,
                ONBOARD_DEVINFO_GUID,
                ONBOARD_DEVINFO_VARATTR,
                u8data,
            )
            .map_err(|e| {
                anyhow!(
                    "Failed to write device credential to {}: {:?}",
                    self.source_desc(),
                    e
                )
            })?;
            Ok(())
        }
    }

    fn perform_deactivation(&self) -> Result<()> {
        let contents = self.load_raw()?;

        let mut fdc = FileDeviceCredential::deserialize_data(&contents)
            .map_err(|e| anyhow!("{:?}", e))
            .with_context(|| {
                format!("Error parsing device credential from {}", self.source_desc())
            })?;

        fdc.active = false;

        let new_dc_contents = fdc
            .serialize_data()
            .map_err(|e| anyhow!("Error serializing deactivated device credential: {:?}", e))?;

        self.store_raw(new_dc_contents)
            .context("Error writing out new device credential for deactivation")
    }
}