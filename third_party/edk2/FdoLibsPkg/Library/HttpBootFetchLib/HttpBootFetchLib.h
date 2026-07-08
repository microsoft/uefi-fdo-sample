/** @file
  HTTP fetch and ISO boot helper library.

  Provides generic HTTP/HTTPS download helpers and optional support for
  booting an in-memory ISO image via the RAM Disk protocol

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef HTTP_BOOT_FETCH_LIB_H_
#define HTTP_BOOT_FETCH_LIB_H_

#include <Uefi.h>

#define HTTP_BOOT_FETCH_DEFAULT_TIMEOUT_MS   30000U
#define HTTP_BOOT_FETCH_MAX_REDIRECTS        5U
#define HTTP_BOOT_FETCH_DEFAULT_MAX_SIZE     (5ULL << 30)
#define HTTP_BOOT_FETCH_DEFAULT_BOOTLOADER   L"\\EFI\\BOOT\\BOOTX64.EFI"

/**
  Download a remote HTTP/HTTPS object into a caller-supplied buffer.

  @param[in]  Url              Fully-qualified URL.
  @param[out] Buffer           Destination buffer.
  @param[in]  BufferSize       Size of Buffer in bytes.
  @param[out] BytesReceived    Number of bytes written to Buffer.

  @retval EFI_SUCCESS            Download succeeded.
  @retval EFI_INVALID_PARAMETER  Invalid parameter.
  @retval EFI_NOT_FOUND          No usable NIC/service binding found.
  @retval EFI_BUFFER_TOO_SMALL   Buffer too small.
  @retval EFI_HTTP_ERROR         Server returned >= 400 status.
  @retval EFI_NO_MAPPING         Too many redirects.
  @retval Others                 Network/protocol/allocation failure.
**/
EFI_STATUS
EFIAPI
HttpBootFetchToBuffer (
  IN  CONST CHAR16  *Url,
  OUT UINT8         *Buffer,
  IN  UINTN          BufferSize,
  OUT UINTN         *BytesReceived
  );

/**
  Download a remote HTTP/HTTPS resource into a buffer that this function
  allocates on behalf of the caller.

  The buffer is allocated with gBS->AllocatePages(EfiLoaderData) so it is
  page-aligned and suitable for handing to firmware services that require
  page-aligned memory (for example, EFI_RAM_DISK_PROTOCOL.Register).

  The caller is responsible for releasing the buffer with
  gBS->FreePages(*Buffer, *PageCount) when it is no longer needed. The
  caller MUST pass the *PageCount value returned by this function -- it
  is NOT equal to EFI_SIZE_TO_PAGES(*BufferSize), because the underlying
  allocation may be larger than the number of bytes actually received.

  @param[in]   Url           NUL-terminated UCS-2 URL of the resource to
                             download. May be either http:// or https://.
                             For HTTPS, TLS trust must already have been
                             provisioned by the platform (e.g. through the
                             EFI_TLS_CA_CERTIFICATE UEFI variable).

  @param[in]   MaxImageSize  Optional upper bound, in bytes, on the size
                             of the allocation. If non-zero, the function
                             reserves exactly EFI_SIZE_TO_PAGES(MaxImageSize)
                             pages and refuses to receive more than
                             MaxImageSize bytes (failing with
                             EFI_BUFFER_TOO_SMALL if the resource is larger).
                             If zero, HTTP_BOOT_FETCH_DEFAULT_MAX_SIZE is
                             used as the cap.

  @param[out]  Buffer        On success, set to the address of the newly
                             allocated, page-aligned buffer holding the
                             received body. The contents up to *BufferSize
                             bytes are valid; bytes beyond that, up to the
                             allocation's true size, are uninitialized.
                             On failure, set to NULL.

  @param[out]  BufferSize    On success, the number of body bytes actually
                             received and stored at *Buffer. May be smaller
                             than the allocation size. On failure, set to 0.

  @param[out]  PageCount     On success, the number of 4 KiB pages that
                             were actually allocated for *Buffer. The caller
                             MUST pass this exact value back to
                             gBS->FreePages when releasing the buffer; do
                             NOT recompute it from *BufferSize. On failure,
                             set to 0.

  @retval EFI_SUCCESS            The resource was downloaded successfully.
  @retval EFI_INVALID_PARAMETER  Url, Buffer, BufferSize, or PageCount is
                                 NULL.
  @retval EFI_OUT_OF_RESOURCES   The page allocation failed (for example,
                                 the firmware could not satisfy a contiguous
                                 allocation of the requested size).
  @retval EFI_DEVICE_ERROR       The server completed the response but
                                 returned an empty body (zero bytes).
  @retval EFI_BUFFER_TOO_SMALL   The response body exceeded MaxImageSize
                                 (or HTTP_BOOT_FETCH_DEFAULT_MAX_SIZE if
                                 MaxImageSize was zero). The allocation was
                                 freed before returning.
  @retval Others                 A status forwarded from
                                 HttpBootFetchInternal() -- typically a
                                 networking, TLS, or HTTP-level error such
                                 as EFI_NOT_FOUND, EFI_HTTP_ERROR,
                                 EFI_NO_MAPPING (redirect loop), or
                                 EFI_TIMEOUT.

  @note  *Buffer, *BufferSize, and *PageCount are always initialized
         (Buffer/BufferSize/PageCount = NULL/0/0 on failure), so it is
         safe for the caller to inspect them unconditionally after the
         call returns.
**/
EFI_STATUS
EFIAPI
HttpBootFetchToAllocatedBuffer (
  IN  CONST CHAR16  *Url,
  IN  UINTN          MaxImageSize  OPTIONAL,
  OUT VOID         **Buffer,
  OUT UINTN         *BufferSize,
  OUT UINTN         *PageCount
  );

/**
  Register an in-memory ISO image as a virtual CD and boot the EFI loader
  from it.

  On successful OS handoff this call typically does not return.

  @param[in]  ImageBuffer       Buffer containing the ISO image.
  @param[in]  ImageSize         ISO size in bytes.
  @param[in]  BootloaderPath    OPTIONAL path inside the ISO. If NULL,
                                HTTP_BOOT_FETCH_DEFAULT_BOOTLOADER is used.

  @retval EFI_SUCCESS            Boot succeeded but returned unexpectedly.
  @retval EFI_INVALID_PARAMETER  Invalid parameter.
  @retval EFI_NOT_FOUND          RamDisk protocol or bootloader not found.
  @retval EFI_LOAD_ERROR         Boot manager failed to boot the image.
  @retval Others                 Lower-level error.
**/
EFI_STATUS
EFIAPI
HttpBootBootIsoFromBuffer (
  IN  VOID          *ImageBuffer,
  IN  UINTN          ImageSize,
  IN  CONST CHAR16  *BootloaderPath OPTIONAL
  );

/**
  Convenience helper: allocate memory, download an ISO over HTTP/HTTPS,
  then boot it.

  @param[in]  Url              Fully-qualified URL of the ISO image.
  @param[in]  MaxImageSize     Maximum size to allocate. If 0,
                               HTTP_BOOT_FETCH_DEFAULT_MAX_SIZE is used.
  @param[in]  BootloaderPath   OPTIONAL path inside the ISO.

  @retval EFI_OUT_OF_RESOURCES  Allocation failed.
  @retval Others                Forwarded from the download or boot helper.
**/
EFI_STATUS
EFIAPI
HttpBootFetchAndBootIso (
  IN  CONST CHAR16  *Url,
  IN  UINTN          MaxImageSize OPTIONAL,
  IN  CONST CHAR16  *BootloaderPath OPTIONAL
  );

#endif // HTTP_BOOT_FETCH_LIB_H_