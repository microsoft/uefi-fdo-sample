## @file
#  Standalone package build description for FdoLibsPkg.
#
#  Used to compile the FdoLibs libraries in isolation via the Dummy anchor
#  module. Not intended as a platform DSC.
#
#  Copyright (c) Microsoft Corporation.
#  SPDX-License-Identifier: BSD-2-Clause-Patent
##

[Defines]
  DSC_SPECIFICATION              = 0x0001001A
  PLATFORM_NAME                  = FdoLibs
  PLATFORM_GUID                  = 8213FF66-F2B1-4988-ADAC-F82AAA5B235A
  PLATFORM_VERSION               = 0.1
  SKUID_IDENTIFIER               = DEFAULT
  SUPPORTED_ARCHITECTURES        = IA32|X64|EBC|AARCH64|RISCV64|LOONGARCH64
  BUILD_TARGETS                  = DEBUG|RELEASE

[PcdsFeatureFlag]

[PcdsFixedAtBuild]


!include MdePkg/MdeLibs.dsc.inc
#
# ==== Library mappings ====
#
[LibraryClasses]

  #
  # Base / fundamental
  #
  BaseLib                           | MdePkg/Library/BaseLib/BaseLib.inf
  BaseMemoryLib                     | MdePkg/Library/BaseMemoryLib/BaseMemoryLib.inf
  BaseMemoryLibSse2                 | MdePkg/Library/BaseMemoryLibSse2/BaseMemoryLibSse2.inf
  BasePrintLib                      | MdePkg/Library/BasePrintLib/BasePrintLib.inf
  BasePcdLib                        | MdePkg/Library/BasePcdLibNull/BasePcdLibNull.inf
  BaseRngLib                        | MdePkg/Library/BaseRngLib/BaseRngLib.inf

  #
  # Stack / toolchain
  #
  StackCheckLib                     | MdePkg/Library/StackCheckLib/StackCheckLib.inf
  StackCheckLibNull                 | MdePkg/Library/StackCheckLibNull/StackCheckLibNull.inf
  StackCheckFailureHookLib          | MdePkg/Library/StackCheckFailureHookLibNull/StackCheckFailureHookLibNull.inf

  #
  # UEFI core
  #
  UefiApplicationEntryPoint         | MdePkg/Library/UefiApplicationEntryPoint/UefiApplicationEntryPoint.inf
  UefiLib                           | MdePkg/Library/UefiLib/UefiLib.inf
  UefiBootServicesTableLib          | MdePkg/Library/UefiBootServicesTableLib/UefiBootServicesTableLib.inf
  UefiRuntimeServicesTableLib       | MdePkg/Library/UefiRuntimeServicesTableLib/UefiRuntimeServicesTableLib.inf
  MemoryAllocationLib               | MdePkg/Library/UefiMemoryAllocationLib/UefiMemoryAllocationLib.inf
  UefiMemoryLib                     | MdePkg/Library/UefiMemoryLib/UefiMemoryLib.inf
  PrintLib                          | MdePkg/Library/BasePrintLib/BasePrintLib.inf
  PcdLib                            | MdePkg/Library/BasePcdLibNull/BasePcdLibNull.inf
  DevicePathLib                     | MdePkg/Library/UefiDevicePathLib/UefiDevicePathLib.inf
  UefiFileHandleLib                 | MdePkg/Library/UefiFileHandleLib/UefiFileHandleLib.inf


  #
  # DXE services
  #
  HobLib                            | MdePkg/Library/DxeHobLib/DxeHobLib.inf
  DxeServicesLib                    | MdePkg/Library/DxeServicesLib/DxeServicesLib.inf
  UefiSortLib                       | MdeModulePkg/Library/UefiSortLib/UefiSortLib.inf
  UefiHiiLib                        | MdeModulePkg/Library/UefiHiiLib/UefiHiiLib.inf
  UefiHiiServicesLib                | MdeModulePkg/Library/UefiHiiServicesLib/UefiHiiServicesLib.inf
  UefiDriverEntryPoint              | MdePkg/Library/UefiDriverEntryPoint/UefiDriverEntryPoint.inf
 
  #
  # Networking / HTTP
  #
  DxeNetLib                         | NetworkPkg/Library/DxeNetLib/DxeNetLib.inf
  DxeHttpLib                        | NetworkPkg/Library/DxeHttpLib/DxeHttpLib.inf
  HttpIoLib                         | NetworkPkg/Library/DxeHttpIoLib/DxeHttpIoLib.inf
  HttpBootFetchLib                  | FdoLibsPkg/Library/HttpBootFetchLib/HttpBootFetchLib.inf
  DpcLib                            | NetworkPkg/Library/DxeDpcLib/DxeDpcLib.inf


  #
  # Crypto
  #
  BaseCryptLib                      | CryptoPkg/Library/BaseCryptLib/BaseCryptLib.inf
  OpensslLib                        | CryptoPkg/Library/OpensslLib/OpensslLibFull.inf
  IntrinsicLib                      | CryptoPkg/Library/IntrinsicLib/IntrinsicLib.inf

  #
  # TPM
  #
  Tpm2CommandLib                    | SecurityPkg/Library/Tpm2CommandLib/Tpm2CommandLib.inf
  Tpm2DeviceLib                     | SecurityPkg/Library/Tpm2DeviceLibTcg2/Tpm2DeviceLibTcg2.inf

  #
  #Debug
  #
  DebugLib                          | MdePkg/Library/UefiDebugLibConOut/UefiDebugLibConOut.inf
  DebugPrintErrorLevelLib           | MdePkg/Library/BaseDebugPrintErrorLevelLib/BaseDebugPrintErrorLevelLib.inf

#
# ==== Dummy anchor module ====
#
[Components]
  FdoLibsPkg/Dummy/Dummy.inf
  FdoLibsPkg/Library/HttpBootFetchLib/HttpBootFetchLib.inf
  NetworkPkg/Library/DxeHttpIoLib/DxeHttpIoLib.inf
  NetworkPkg/Library/DxeDpcLib/DxeDpcLib.inf
  SecurityPkg/Library/Tpm2CommandLib/Tpm2CommandLib.inf
  SecurityPkg/Library/Tpm2DeviceLibTcg2/Tpm2DeviceLibTcg2.inf
  MdePkg/Library/BaseMemoryLibSse2/BaseMemoryLibSse2.inf
  MdePkg/Library/BasePrintLib/BasePrintLib.inf
  MdePkg/Library/BasePcdLibNull/BasePcdLibNull.inf
  MdePkg/Library/BaseRngLib/BaseRngLib.inf
  MdePkg/Library/DxeServicesLib/DxeServicesLib.inf
  MdePkg/Library/StackCheckLibNull/StackCheckLibNull.inf
  MdePkg/Library/UefiLib/UefiLib.inf
  MdePkg/Library/UefiBootServicesTableLib/UefiBootServicesTableLib.inf
  MdePkg/Library/UefiRuntimeServicesTableLib/UefiRuntimeServicesTableLib.inf
  MdePkg/Library/UefiMemoryAllocationLib/UefiMemoryAllocationLib.inf
  MdePkg/Library/UefiMemoryLib/UefiMemoryLib.inf
  MdePkg/Library/BasePrintLib/BasePrintLib.inf
  MdePkg/Library/BasePcdLibNull/BasePcdLibNull.inf
  MdePkg/Library/UefiDevicePathLib/UefiDevicePathLib.inf
  MdePkg/Library/UefiFileHandleLib/UefiFileHandleLib.inf
  NetworkPkg/Library/DxeNetLib/DxeNetLib.inf
  NetworkPkg/Library/DxeHttpLib/DxeHttpLib.inf
  CryptoPkg/Library/BaseCryptLib/BaseCryptLib.inf
  CryptoPkg/Library/OpensslLib/OpensslLibFull.inf
  CryptoPkg/Library/IntrinsicLib/IntrinsicLib.inf
  ShellPkg/Library/UefiShellLib/UefiShellLib.inf
  ShellPkg/Library/UefiShellCEntryLib/UefiShellCEntryLib.inf


[BuildOptions]
  MSFT:*_*_IA32_CC_FLAGS = /GL-
  MSFT:*_*_X64_CC_FLAGS  = /GL-


