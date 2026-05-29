/** @file
  HTTP fetch and ISO boot helper library.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "HttpBootFetchLib.h"

#include <Uefi.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiBootManagerLib.h>
#include <Library/HttpLib.h>
#include <Library/HttpIoLib.h>
#include <Library/NetLib.h>

#include <Protocol/Http.h>
#include <Protocol/RamDisk.h>
#include <Protocol/ServiceBinding.h>
#include <Protocol/ManagedNetwork.h>
#include <Protocol/SimpleFileSystem.h>
#include <Protocol/DevicePath.h>

#include <Guid/FileInfo.h>

#define HTTP_BOOT_FETCH_USER_AGENT  "FDO/1.0 EDKII"

// Provided by HttpBootFetchLibAutoGen.c. Referencing it from a DEBUG() in
// HttpBootFetchInternal() forces the linker to pull HttpBootFetchLibAutoGen.obj
// out of the static library, which in turn provides the FixedAtBuild PCDs and
// EFI_GUID externs that DebugLib / UefiDevicePathLib
// transitively reference.
extern CHAR8 *gEfiCallerBaseName;

STATIC
BOOLEAN
HttpBootFetchIsRedirect (
  IN EFI_HTTP_STATUS_CODE  Code
  )
{
  switch (Code) {
    case HTTP_STATUS_300_MULTIPLE_CHOICES:
    case HTTP_STATUS_301_MOVED_PERMANENTLY:
    case HTTP_STATUS_302_FOUND:
    case HTTP_STATUS_303_SEE_OTHER:
    case HTTP_STATUS_305_USE_PROXY:
    case HTTP_STATUS_307_TEMPORARY_REDIRECT:
    case HTTP_STATUS_308_PERMANENT_REDIRECT:
      return TRUE;
    default:
      return FALSE;
  }
}

STATIC
EFI_STATUS
HttpBootFetchLocateNic (
  OUT EFI_HANDLE  *NicHandle
  )
{
  EFI_STATUS  Status;
  EFI_HANDLE  *Handles;
  UINTN        Count;

  if (NicHandle == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Handles = NULL;
  Status  = gBS->LocateHandleBuffer (
                   ByProtocol,
                   &gEfiManagedNetworkServiceBindingProtocolGuid,
                   NULL,
                   &Count,
                   &Handles
                   );
  if (EFI_ERROR (Status) || (Count == 0)) {
    if (Handles != NULL) {
      FreePool (Handles);
    }
    return EFI_NOT_FOUND;
  }

  *NicHandle = Handles[0];
  FreePool (Handles);
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
HttpBootFetchSplitUrl (
  IN  CONST CHAR16  *Url,
  OUT CHAR16        **Host,
  OUT CHAR16        **Path
  )
{
  CONST CHAR16  *SchemeSep;
  CONST CHAR16  *HostStart;
  CONST CHAR16  *HostEnd;
  CONST CHAR16  *PathStart;
  UINTN          HostLen;
  UINTN          PathLen;

  if ((Url == NULL) || (Host == NULL) || (Path == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  *Host = NULL;
  *Path = NULL;

  SchemeSep = StrStr (Url, L"://");
  HostStart = (SchemeSep != NULL) ? (SchemeSep + 3) : Url;

  HostEnd = HostStart;
  while ((*HostEnd != CHAR_NULL) && (*HostEnd != L'/')) {
    HostEnd++;
  }

  PathStart = HostEnd;
  HostLen = (UINTN)(HostEnd - HostStart);
  if (HostLen == 0) {
    return EFI_INVALID_PARAMETER;
  }

  *Host = AllocateZeroPool ((HostLen + 1) * sizeof (CHAR16));
  if (*Host == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  CopyMem (*Host, HostStart, HostLen * sizeof (CHAR16));

  if (*HostEnd == CHAR_NULL) {
    *Path = AllocateCopyPool (sizeof (L"/"), L"/");
  } else {
    PathLen = StrLen (PathStart);
    *Path   = AllocateZeroPool ((PathLen + 1) * sizeof (CHAR16));
    if (*Path != NULL) {
      CopyMem (*Path, PathStart, PathLen * sizeof (CHAR16));
    }
  }

  if (*Path == NULL) {
    FreePool (*Host);
    *Host = NULL;
    return EFI_OUT_OF_RESOURCES;
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
HttpBootFetchInternal (
  IN  CONST CHAR16  *Url,
  OUT UINT8         *Buffer,
  IN  UINTN          BufferSize,
  OUT UINTN         *BytesReceived
  )
{
  EFI_STATUS              Status;
  EFI_HANDLE              NicHandle;
  HTTP_IO                 HttpIo;
  HTTP_IO_CONFIG_DATA     Config;
  BOOLEAN                 HttpIoCreated;
  CHAR16                 *CurrentUrl;
  UINTN                   RedirectCount;

  if ((Url == NULL) || (Buffer == NULL) || (BufferSize == 0) ||
      (BytesReceived == NULL))
  {
    return EFI_INVALID_PARAMETER;
  }

  *BytesReceived = 0;
  HttpIoCreated  = FALSE;
  CurrentUrl     = NULL;

  Status = HttpBootFetchLocateNic (&NicHandle);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "%a: no NIC (%r)\n", gEfiCallerBaseName, Status));
    return Status;
  }

  ZeroMem (&Config, sizeof (Config));
  Config.Config4.HttpVersion       = HttpVersion11;
  Config.Config4.UseDefaultAddress = TRUE;
  Config.Config4.RequestTimeOut    = HTTP_BOOT_FETCH_DEFAULT_TIMEOUT_MS;
  Config.Config4.ResponseTimeOut   = HTTP_BOOT_FETCH_DEFAULT_TIMEOUT_MS;

  Status = HttpIoCreateIo (
             gImageHandle,
             NicHandle,
             IP_VERSION_4,
             &Config,
             NULL,
             NULL,
             &HttpIo
             );
  if (EFI_ERROR (Status)) {
    return Status;
  }
  HttpIoCreated = TRUE;

  CurrentUrl = AllocateCopyPool ((StrLen (Url) + 1) * sizeof (CHAR16), Url);
  if (CurrentUrl == NULL) {
    Status = EFI_OUT_OF_RESOURCES;
    goto Exit;
  }

  for (RedirectCount = 0; RedirectCount < HTTP_BOOT_FETCH_MAX_REDIRECTS; RedirectCount++) {
    EFI_HTTP_REQUEST_DATA   Request;
    EFI_HTTP_HEADER         Headers[3];
    HTTP_IO_RESPONSE_DATA   Response;
    CHAR16                 *Host;
    CHAR16                 *Path;
    CHAR8                   HostAscii[256];
    EFI_HTTP_HEADER        *Header;
    UINTN                   Offset;
    UINTN                   ContentLength;
    BOOLEAN                 IsChunked;
    LIST_ENTRY             *ChunkList;
    LIST_ENTRY             *Link;
    HTTP_IO_CHUNKS         *Chunk;
    UINTN                   TotalChunkLength;
    CHAR16                 *RedirectUrl;

    Host             = NULL;
    Path             = NULL;
    Offset           = 0;
    ContentLength    = 0;
    IsChunked        = FALSE;
    ChunkList        = NULL;
    TotalChunkLength = 0;
    RedirectUrl      = NULL;

    Status = HttpBootFetchSplitUrl (CurrentUrl, &Host, &Path);
    if (EFI_ERROR (Status)) {
      goto Exit;
    }

    Status = UnicodeStrToAsciiStrS (Host, HostAscii, sizeof (HostAscii));
    if (EFI_ERROR (Status)) {
      FreePool (Host);
      FreePool (Path);
      goto Exit;
    }

    ZeroMem (&Request, sizeof (Request));
    ZeroMem (&Headers, sizeof (Headers));
    Request.Method        = HttpMethodGet;
    Request.Url           = CurrentUrl;
    Headers[0].FieldName  = "Host";
    Headers[0].FieldValue = HostAscii;
    Headers[1].FieldName  = "Connection";
    Headers[1].FieldValue = "close";
    Headers[2].FieldName  = "User-Agent";
    Headers[2].FieldValue = HTTP_BOOT_FETCH_USER_AGENT;

    Status = HttpIoSendRequest (
               &HttpIo,
               &Request,
               ARRAY_SIZE (Headers),
               Headers,
               0,
               NULL
               );
    FreePool (Host);
    FreePool (Path);
    if (EFI_ERROR (Status)) {
      goto Exit;
    }

    ZeroMem (&Response, sizeof (Response));
    Status = HttpIoRecvResponse (&HttpIo, TRUE, &Response);
    if (EFI_ERROR (Status) || EFI_ERROR (Response.Status)) {
      Status = EFI_ERROR (Status) ? Status : Response.Status;
      goto Exit;
    }

    if (HttpBootFetchIsRedirect (Response.Response.StatusCode)) {
      Header = HttpFindHeader (Response.HeaderCount, Response.Headers, "Location");
      if ((Header == NULL) || (Header->FieldValue == NULL)) {
        FreePool (Response.Headers);
        Status = EFI_NOT_FOUND;
        goto Exit;
      }

      RedirectUrl = AllocateZeroPool (
                      (AsciiStrLen (Header->FieldValue) + 1) * sizeof (CHAR16)
                      );
      if (RedirectUrl == NULL) {
        FreePool (Response.Headers);
        Status = EFI_OUT_OF_RESOURCES;
        goto Exit;
      }

      Status = AsciiStrToUnicodeStrS (
                 Header->FieldValue,
                 RedirectUrl,
                 AsciiStrLen (Header->FieldValue) + 1
                 );
      FreePool (Response.Headers);
      if (EFI_ERROR (Status)) {
        FreePool (RedirectUrl);
        goto Exit;
      }

      FreePool (CurrentUrl);
      CurrentUrl = RedirectUrl;
      continue;
    }

    if (Response.Response.StatusCode >= HTTP_STATUS_400_BAD_REQUEST) {
      FreePool (Response.Headers);
      Status = EFI_HTTP_ERROR;
      goto Exit;
    }

    Header = HttpFindHeader (
               Response.HeaderCount,
               Response.Headers,
               "Transfer-Encoding"
               );
    IsChunked = ((Header != NULL) &&
                 (AsciiStrCmp (Header->FieldValue, "chunked") == 0));

    if (IsChunked) {
      Status = HttpIoGetChunkedTransferContent (
                 &HttpIo,
                 Response.HeaderCount,
                 Response.Headers,
                 &ChunkList,
                 &TotalChunkLength
                 );
      FreePool (Response.Headers);
      if (EFI_ERROR (Status)) {
        goto Exit;
      }

      if (TotalChunkLength > BufferSize) {
        /* Destination beffer is too samll, free every chunk + the list head, then exit */
        while (!IsListEmpty (ChunkList)) {
          Link  = GetFirstNode (ChunkList);
          Chunk = BASE_CR (Link, HTTP_IO_CHUNKS, NextChunk);
          RemoveEntryList (Link);
          if (Chunk->Data != NULL) {
            FreePool (Chunk->Data);
          }
          FreePool (Chunk);
        }
        FreePool (ChunkList);
        Status = EFI_BUFFER_TOO_SMALL;
        goto Exit;
      }

      for (Link = GetFirstNode (ChunkList);
           !IsNull (ChunkList, Link);
           Link = GetNextNode (ChunkList, Link))
      {
        /* Copy each chunk to the contiguous destination buffer */
        Chunk = BASE_CR (Link, HTTP_IO_CHUNKS, NextChunk);
        CopyMem (Buffer + Offset, Chunk->Data, Chunk->Length);
        Offset += Chunk->Length;
      }

      while (!IsListEmpty (ChunkList)) {
        /* Free every chunk + the list head */
        Link  = GetFirstNode (ChunkList);
        Chunk = BASE_CR (Link, HTTP_IO_CHUNKS, NextChunk);
        RemoveEntryList (Link);
        if (Chunk->Data != NULL) {
          FreePool (Chunk->Data);
        }
        FreePool (Chunk);
      }
      FreePool (ChunkList);

      *BytesReceived = Offset;
      Status         = EFI_SUCCESS;
      goto Exit;
    }

    /* For non-chunked responses */
    HttpIoGetContentLength (Response.HeaderCount, Response.Headers, &ContentLength);

    if ((Response.Body != NULL) && (Response.BodyLength > 0)) {
      if (Response.BodyLength > BufferSize) {
        FreePool (Response.Headers);
        Status = EFI_BUFFER_TOO_SMALL;
        goto Exit;
      }

      CopyMem (Buffer, Response.Body, Response.BodyLength);
      Offset = Response.BodyLength;
    }

    FreePool (Response.Headers);

    while ((ContentLength == 0) || (Offset < ContentLength)) {
      ZeroMem (&Response, sizeof (Response));
      Response.BodyLength = MIN (
                              BufferSize - Offset,
                              (UINTN)HTTP_IO_MAX_SEND_PAYLOAD * 32
                              );
      Response.Body = (CHAR8 *)(Buffer + Offset);

      Status = HttpIoRecvResponse (&HttpIo, FALSE, &Response);
      if (EFI_ERROR (Status) || EFI_ERROR (Response.Status)) {
        Status = EFI_ERROR (Status) ? Status : Response.Status;
        if ((Status == EFI_END_OF_FILE) || (Status == EFI_CONNECTION_FIN)) {
          Status = EFI_SUCCESS;
        }
        break;
      }

      if (Response.BodyLength == 0) {
        break;
      }

      Offset += Response.BodyLength;
      if (Offset > BufferSize) {
        Status = EFI_BUFFER_TOO_SMALL;
        break;
      }
    }

    if (!EFI_ERROR (Status)) {
      *BytesReceived = Offset;
    }
    goto Exit;
  }

  Status = EFI_NO_MAPPING;

Exit:
  if (CurrentUrl != NULL) {
    FreePool (CurrentUrl);
  }

  if (HttpIoCreated) {
    HttpIoDestroyIo (&HttpIo);
  }

  return Status;
}

STATIC
EFI_DEVICE_PATH_PROTOCOL *
HttpBootBuildBootDevicePath (
  IN EFI_DEVICE_PATH_PROTOCOL  *RamDiskDevicePath,
  IN CONST CHAR16              *BootloaderPath
  )
{
  EFI_STATUS                Status;
  EFI_HANDLE               *Handles;
  UINTN                     Count;
  UINTN                     Index;
  EFI_DEVICE_PATH_PROTOCOL *FsDevPath;
  EFI_DEVICE_PATH_PROTOCOL *BootPath;
  UINTN                     PrefixSize;

  Handles    = NULL;
  BootPath   = NULL;
  PrefixSize = GetDevicePathSize (RamDiskDevicePath) - sizeof (EFI_DEVICE_PATH_PROTOCOL);

  Status = gBS->LocateHandleBuffer (
                  ByProtocol,
                  &gEfiSimpleFileSystemProtocolGuid,
                  NULL,
                  &Count,
                  &Handles
                  );
  if (EFI_ERROR (Status)) {
    return NULL;
  }

  for (Index = 0; Index < Count; Index++) {
    Status = gBS->HandleProtocol (
                    Handles[Index],
                    &gEfiDevicePathProtocolGuid,
                    (VOID **)&FsDevPath
                    );
    if (EFI_ERROR (Status) || (FsDevPath == NULL)) {
      continue;
    }

    if ((GetDevicePathSize (FsDevPath) >= GetDevicePathSize (RamDiskDevicePath)) &&
        (CompareMem (FsDevPath, RamDiskDevicePath, PrefixSize) == 0))
    {
      BootPath = FileDevicePath (Handles[Index], (CHAR16 *)BootloaderPath);
      break;
    }
  }

  FreePool (Handles);
  return BootPath;
}

EFI_STATUS
EFIAPI
HttpBootFetchToBuffer (
  IN  CONST CHAR16  *Url,
  OUT UINT8         *Buffer,
  IN  UINTN          BufferSize,
  OUT UINTN         *BytesReceived
  )
{
  return HttpBootFetchInternal (Url, Buffer, BufferSize, BytesReceived);
}

EFI_STATUS
EFIAPI
HttpBootFetchToAllocatedBuffer (
  IN  CONST CHAR16  *Url,
  IN  UINTN          MaxImageSize OPTIONAL,
  OUT VOID         **Buffer,
  OUT UINTN         *BufferSize,
  OUT UINTN         *PageCount       // pages actually allocated
  )
{
  EFI_STATUS            Status;
  EFI_PHYSICAL_ADDRESS  Pages;
  UINTN                 Capacity;
  UINTN                 PagesCount;
  UINTN                 Received;

  if ((Url == NULL) || (Buffer == NULL) || (BufferSize == NULL) || (PageCount == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  *Buffer     = NULL;
  *BufferSize = 0;
  *PageCount  = 0;

  Capacity   = (MaxImageSize != 0) ? MaxImageSize : HTTP_BOOT_FETCH_DEFAULT_MAX_SIZE;
  PagesCount = EFI_SIZE_TO_PAGES (Capacity);
  Pages      = 0;

  Status = gBS->AllocatePages (
                  AllocateAnyPages,
                  EfiLoaderData,
                  PagesCount,
                  &Pages
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Received = 0;
  Status   = HttpBootFetchInternal (
               Url,
               (UINT8 *)(UINTN)Pages,
               Capacity,
               &Received
               );
  if (EFI_ERROR (Status) || (Received == 0)) {
    gBS->FreePages (Pages, PagesCount);
    return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
  }

  *Buffer     = (VOID *)(UINTN)Pages;
  *BufferSize = Received;
  *PageCount  = PagesCount;     // hand the bookkeeping back to the caller
  return EFI_SUCCESS;
}

STATIC
VOID
HttpBootFetchConnectRamDisk (
  IN EFI_DEVICE_PATH_PROTOCOL  *RamDiskDevicePath
  )
{
  EFI_STATUS                Status;
  EFI_DEVICE_PATH_PROTOCOL *Remaining;
  EFI_HANDLE                Handle;

  //
  // Find the handle that owns RamDiskDevicePath, then recursively connect
  // controllers below it so that PartitionDxe / FAT / etc. produce a
  // SimpleFileSystem on the new RAM Disk.
  //
  Remaining = RamDiskDevicePath;
  Status    = gBS->LocateDevicePath (
                     &gEfiDevicePathProtocolGuid,
                     &Remaining,
                     &Handle
                     );
  if (!EFI_ERROR (Status)) {
    gBS->ConnectController (Handle, NULL, NULL, TRUE);
  }
}

EFI_STATUS
EFIAPI
HttpBootBootIsoFromBuffer (
  IN  VOID          *ImageBuffer,
  IN  UINTN          ImageSize,
  IN  CONST CHAR16  *BootloaderPath OPTIONAL
  )
{
  EFI_STATUS                 Status;
  EFI_RAM_DISK_PROTOCOL     *RamDisk;
  EFI_DEVICE_PATH_PROTOCOL  *RamDiskDevicePath;
  EFI_DEVICE_PATH_PROTOCOL  *BootDevicePath;
  EFI_HANDLE                 LoadedImageHandle;
  CONST CHAR16              *EffectiveBootloaderPath;

  if ((ImageBuffer == NULL) || (ImageSize == 0)) {
    return EFI_INVALID_PARAMETER;
  }

  EffectiveBootloaderPath =
    (BootloaderPath != NULL) ? BootloaderPath : HTTP_BOOT_FETCH_DEFAULT_BOOTLOADER;

  Status = gBS->LocateProtocol (
                  &gEfiRamDiskProtocolGuid,
                  NULL,
                  (VOID **)&RamDisk
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  RamDiskDevicePath = NULL;
  Status            = RamDisk->Register (
                                 (EFI_PHYSICAL_ADDRESS)(UINTN)ImageBuffer,
                                 (UINT64)ImageSize,
                                 &gEfiVirtualCdGuid,
                                 NULL,
                                 &RamDiskDevicePath
                                 );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  HttpBootFetchConnectRamDisk (RamDiskDevicePath);

  BootDevicePath = HttpBootBuildBootDevicePath (
                     RamDiskDevicePath,
                     EffectiveBootloaderPath
                     );
  if (BootDevicePath == NULL) {
    RamDisk->Unregister (RamDiskDevicePath);
    return EFI_NOT_FOUND;
  }

  LoadedImageHandle = NULL;
  Status            = gBS->LoadImage (
                             FALSE,            // Not BootPolicy: exact path required
                             gImageHandle,     // Parent
                             BootDevicePath,
                             NULL,             // No source buffer
                             0,
                             &LoadedImageHandle
                             );
  FreePool (BootDevicePath);
  if (EFI_ERROR (Status)) {
    RamDisk->Unregister (RamDiskDevicePath);
    return Status;
  }

  //
  // On success, StartImage typically does not return.
  // If it does, treat that as failure and clean up the loaded image and
  // RAM Disk.
  //
  Status = gBS->StartImage (LoadedImageHandle, NULL, NULL);
  gBS->UnloadImage (LoadedImageHandle);

  RamDisk->Unregister (RamDiskDevicePath);
  return EFI_ERROR (Status) ? Status : EFI_LOAD_ERROR;
}

EFI_STATUS
EFIAPI
HttpBootFetchAndBootIso (
  IN  CONST CHAR16  *Url,
  IN  UINTN          MaxImageSize OPTIONAL,
  IN  CONST CHAR16  *BootloaderPath OPTIONAL
  )
{
  EFI_STATUS            Status;
  EFI_PHYSICAL_ADDRESS  Buffer;
  UINTN                 Capacity;
  UINTN                 BytesReceived;

  if (Url == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Capacity = (MaxImageSize != 0) ? MaxImageSize : HTTP_BOOT_FETCH_DEFAULT_MAX_SIZE;
  Buffer   = 0;

  Status = gBS->AllocatePages (
                  AllocateAnyPages,
                  EfiLoaderData,
                  EFI_SIZE_TO_PAGES (Capacity),
                  &Buffer
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  BytesReceived = 0;
  Status        = HttpBootFetchToBuffer (
                    Url,
                    (UINT8 *)(UINTN)Buffer,
                    Capacity,
                    &BytesReceived
                    );
  if (EFI_ERROR (Status) || (BytesReceived == 0)) {
    gBS->FreePages (Buffer, EFI_SIZE_TO_PAGES (Capacity));
    return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
  }

  Status = HttpBootBootIsoFromBuffer (
             (VOID *)(UINTN)Buffer,
             BytesReceived,
             BootloaderPath
             );

  gBS->FreePages (Buffer, EFI_SIZE_TO_PAGES (Capacity));
  return Status;
}
