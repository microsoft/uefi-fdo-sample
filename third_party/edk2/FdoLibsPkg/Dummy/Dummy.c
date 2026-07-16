/** @file
  Dummy UEFI application entry point.

  Anchor module that forces the FdoLibs library set to compile in a standalone
  package build. Performs no runtime work.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

EFI_STATUS
EFIAPI
DummyEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  return EFI_SUCCESS;
}
