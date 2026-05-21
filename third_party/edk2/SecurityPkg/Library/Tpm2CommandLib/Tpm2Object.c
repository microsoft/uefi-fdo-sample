/** @file
  Implement TPM2 Object related command.

Copyright (c) 2017 - 2018, Intel Corporation. All rights reserved. <BR>
Copyright (c) Microsoft Corporation. <BR>
SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <IndustryStandard/UefiTcgPlatform.h>
#include <Library/Tpm2CommandLib.h>
#include <Library/Tpm2DeviceLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>

#pragma pack(1)

typedef struct {
  TPM2_COMMAND_HEADER    Header;
  TPMI_DH_OBJECT         ObjectHandle;
} TPM2_READ_PUBLIC_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  TPM2B_PUBLIC            OutPublic;
  TPM2B_NAME              Name;
  TPM2B_NAME              QualifiedName;
} TPM2_READ_PUBLIC_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER       Header;
  TPMI_DH_OBJECT            ParentHandle;
  UINT32                    AuthSessionSize;
  TPMS_AUTH_COMMAND         AuthSession;
  TPM2B_SENSITIVE_CREATE    InSensitive;
  TPM2B_PUBLIC              InPublic;
  TPM2B_DATA                OutsideInfo;
  TPML_PCR_SELECTION        CreationPCR;
} TPM2_CREATE_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  AuthSessionSize;
  TPM2B_PRIVATE           OutPrivate;
  TPM2B_PUBLIC            OutPublic;
  TPM2B_CREATION_DATA     CreationData;
  TPM2B_DIGEST            CreationHash;
  TPMT_TK_CREATION        CreationTicket ;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_CREATE_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER       Header;
  TPMI_DH_OBJECT            ParentHandle;
  UINT32                    AuthSessionSize;
  TPMS_AUTH_COMMAND         AuthSession;
  TPM2B_PRIVATE             InPrivate;
  TPM2B_PUBLIC              InPublic;
} TPM2_LOAD_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  TPM_HANDLE              ObjectHandle;
  UINT32                  AuthSessionSize;
  TPM2B_NAME              Name;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_LOAD_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER       Header;
  TPMI_DH_OBJECT            ObjectHandle;
  UINT32                    AuthSessionSize;
  TPMS_AUTH_COMMAND         AuthSession;
  TPM2B_MAX_BUFFER          InBuffer;
  TPMI_ALG_HASH              HashAlg;
} TPM2_HMAC_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  AuthSessionSize;
  TPM2B_DIGEST            OutHMAC;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_HMAC_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER       Header;
  TPMI_DH_OBJECT            ObjectHandle;
  UINT32                    AuthSessionSize;
  TPMS_AUTH_COMMAND         AuthSession;
  TPM2B_DIGEST              Digest;
  TPMT_SIG_SCHEME           InScheme;
  TPMT_TK_HASHCHECK         Validation;
} TPM2_SIGN_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  AuthSessionSize;
  TPMT_SIGNATURE          Signature;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_SIGN_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER       Header;
  TPMI_DH_OBJECT            ItemHandle;
  UINT32                    AuthSessionSize;
  TPMS_AUTH_COMMAND         AuthSession;
} TPM2_UNSEAL_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  AuthSessionSize;
  TPM2B_SENSITIVE_DATA    OutData;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_UNSEAL_RESPONSE;
#pragma pack()

/**
  This command allows access to the public area of a loaded object.

  @param[in]  ObjectHandle            TPM handle of an object
  @param[out] OutPublic               Structure containing the public area of an object
  @param[out] Name                    Name of the object
  @param[out] QualifiedName           The Qualified Name of the object

  @retval EFI_SUCCESS      Operation completed successfully.
  @retval EFI_DEVICE_ERROR Unexpected device behavior.
**/
EFI_STATUS
EFIAPI
Tpm2ReadPublic (
  IN  TPMI_DH_OBJECT  ObjectHandle,
  OUT TPM2B_PUBLIC    *OutPublic,
  OUT TPM2B_NAME      *Name,
  OUT TPM2B_NAME      *QualifiedName
  )
{
  EFI_STATUS                 Status;
  TPM2_READ_PUBLIC_COMMAND   SendBuffer;
  TPM2_READ_PUBLIC_RESPONSE  RecvBuffer;
  UINT32                     SendBufferSize;
  UINT32                     RecvBufferSize;
  TPM_RC                     ResponseCode;
  UINT8                      *Buffer;
  UINT16                     OutPublicSize;
  UINT16                     NameSize;
  UINT16                     QualifiedNameSize;

  //
  // Construct command
  //
  SendBuffer.Header.tag         = SwapBytes16 (TPM_ST_NO_SESSIONS);
  SendBuffer.Header.commandCode = SwapBytes32 (TPM_CC_ReadPublic);

  SendBuffer.ObjectHandle = SwapBytes32 (ObjectHandle);

  SendBufferSize              = (UINT32)sizeof (SendBuffer);
  SendBuffer.Header.paramSize = SwapBytes32 (SendBufferSize);

  //
  // send Tpm command
  //
  RecvBufferSize = sizeof (RecvBuffer);
  Status         = Tpm2SubmitCommand (SendBufferSize, (UINT8 *)&SendBuffer, &RecvBufferSize, (UINT8 *)&RecvBuffer);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
    DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - RecvBufferSize Error - %x\n", RecvBufferSize));
    return EFI_DEVICE_ERROR;
  }

  ResponseCode = SwapBytes32 (RecvBuffer.Header.responseCode);
  if (ResponseCode != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - responseCode - %x\n", SwapBytes32 (RecvBuffer.Header.responseCode)));
  }

  switch (ResponseCode) {
    case TPM_RC_SUCCESS:
      // return data
      break;
    case TPM_RC_SEQUENCE:
      // objectHandle references a sequence object
      return EFI_INVALID_PARAMETER;
    default:
      return EFI_DEVICE_ERROR;
  }

  //
  // Basic check
  //
  OutPublicSize = SwapBytes16 (RecvBuffer.OutPublic.size);
  if (OutPublicSize > sizeof (TPMT_PUBLIC)) {
    DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - OutPublicSize error %x\n", OutPublicSize));
    return EFI_DEVICE_ERROR;
  }

  NameSize = SwapBytes16 (
               ReadUnaligned16 (
                 (UINT16 *)((UINT8 *)&RecvBuffer + sizeof (TPM2_RESPONSE_HEADER) +
                            sizeof (UINT16) + OutPublicSize)
                 )
               );
  if (NameSize > sizeof (TPMU_NAME)) {
    DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - NameSize error %x\n", NameSize));
    return EFI_DEVICE_ERROR;
  }

  QualifiedNameSize = SwapBytes16 (
                        ReadUnaligned16 (
                          (UINT16 *)((UINT8 *)&RecvBuffer + sizeof (TPM2_RESPONSE_HEADER) +
                                     sizeof (UINT16) + OutPublicSize +
                                     sizeof (UINT16) + NameSize)
                          )
                        );
  if (QualifiedNameSize > sizeof (TPMU_NAME)) {
    DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - QualifiedNameSize error %x\n", QualifiedNameSize));
    return EFI_DEVICE_ERROR;
  }

  if (RecvBufferSize != sizeof (TPM2_RESPONSE_HEADER) + sizeof (UINT16) + OutPublicSize + sizeof (UINT16) + NameSize + sizeof (UINT16) + QualifiedNameSize) {
    DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - RecvBufferSize %x Error - OutPublicSize %x, NameSize %x, QualifiedNameSize %x\n", RecvBufferSize, OutPublicSize, NameSize, QualifiedNameSize));
    return EFI_DEVICE_ERROR;
  }

  //
  // Return the response
  //
  Buffer = (UINT8 *)&RecvBuffer.OutPublic;
  CopyMem (OutPublic, &RecvBuffer.OutPublic, sizeof (UINT16) + OutPublicSize);
  OutPublic->size               = OutPublicSize;
  OutPublic->publicArea.type    = SwapBytes16 (OutPublic->publicArea.type);
  OutPublic->publicArea.nameAlg = SwapBytes16 (OutPublic->publicArea.nameAlg);
  WriteUnaligned32 ((UINT32 *)&OutPublic->publicArea.objectAttributes, SwapBytes32 (ReadUnaligned32 ((UINT32 *)&OutPublic->publicArea.objectAttributes)));
  Buffer                                = (UINT8 *)&RecvBuffer.OutPublic.publicArea.authPolicy;
  OutPublic->publicArea.authPolicy.size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer                               += sizeof (UINT16);
  if (OutPublic->publicArea.authPolicy.size > sizeof (TPMU_HA)) {
    DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - authPolicy.size error %x\n", OutPublic->publicArea.authPolicy.size));
    return EFI_DEVICE_ERROR;
  }

  CopyMem (OutPublic->publicArea.authPolicy.buffer, Buffer, OutPublic->publicArea.authPolicy.size);
  Buffer += OutPublic->publicArea.authPolicy.size;

  // TPMU_PUBLIC_PARMS
  switch (OutPublic->publicArea.type) {
    case TPM_ALG_KEYEDHASH:
      OutPublic->publicArea.parameters.keyedHashDetail.scheme.scheme = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                                        += sizeof (UINT16);
      switch (OutPublic->publicArea.parameters.keyedHashDetail.scheme.scheme) {
        case TPM_ALG_HMAC:
          OutPublic->publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                      += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          OutPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                      += sizeof (UINT16);
          OutPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.kdf     = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                      += sizeof (UINT16);
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      break;
    case TPM_ALG_SYMCIPHER:
      OutPublic->publicArea.parameters.symDetail.algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                              += sizeof (UINT16);
      switch (OutPublic->publicArea.parameters.symDetail.algorithm) {
        case TPM_ALG_AES:
          OutPublic->publicArea.parameters.symDetail.keyBits.aes = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                += sizeof (UINT16);
          OutPublic->publicArea.parameters.symDetail.mode.aes    = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          OutPublic->publicArea.parameters.symDetail.keyBits.SM4 = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                += sizeof (UINT16);
          OutPublic->publicArea.parameters.symDetail.mode.SM4    = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          OutPublic->publicArea.parameters.symDetail.keyBits.xor_ = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                 += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      break;
    case TPM_ALG_RSA:
      OutPublic->publicArea.parameters.rsaDetail.symmetric.algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                                        += sizeof (UINT16);
      switch (OutPublic->publicArea.parameters.rsaDetail.symmetric.algorithm) {
        case TPM_ALG_AES:
          OutPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.aes = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                          += sizeof (UINT16);
          OutPublic->publicArea.parameters.rsaDetail.symmetric.mode.aes    = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                          += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          OutPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.SM4 = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                          += sizeof (UINT16);
          OutPublic->publicArea.parameters.rsaDetail.symmetric.mode.SM4    = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                          += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      OutPublic->publicArea.parameters.rsaDetail.scheme.scheme = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                                  += sizeof (UINT16);
      switch (OutPublic->publicArea.parameters.rsaDetail.scheme.scheme) {
        case TPM_ALG_RSASSA:
          OutPublic->publicArea.parameters.rsaDetail.scheme.details.rsassa.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                  += sizeof (UINT16);
          break;
        case TPM_ALG_RSAPSS:
          OutPublic->publicArea.parameters.rsaDetail.scheme.details.rsapss.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                  += sizeof (UINT16);
          break;
        case TPM_ALG_RSAES:
          break;
        case TPM_ALG_OAEP:
          OutPublic->publicArea.parameters.rsaDetail.scheme.details.oaep.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      OutPublic->publicArea.parameters.rsaDetail.keyBits  = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                             += sizeof (UINT16);
      OutPublic->publicArea.parameters.rsaDetail.exponent = SwapBytes32 (ReadUnaligned32 ((UINT32 *)Buffer));
      Buffer                                             += sizeof (UINT32);
      break;
    case TPM_ALG_ECC:
      OutPublic->publicArea.parameters.eccDetail.symmetric.algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                                        += sizeof (UINT16);
      switch (OutPublic->publicArea.parameters.eccDetail.symmetric.algorithm) {
        case TPM_ALG_AES:
          OutPublic->publicArea.parameters.eccDetail.symmetric.keyBits.aes = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                          += sizeof (UINT16);
          OutPublic->publicArea.parameters.eccDetail.symmetric.mode.aes    = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                          += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          OutPublic->publicArea.parameters.eccDetail.symmetric.keyBits.SM4 = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                          += sizeof (UINT16);
          OutPublic->publicArea.parameters.eccDetail.symmetric.mode.SM4    = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                          += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      OutPublic->publicArea.parameters.eccDetail.scheme.scheme = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                                  += sizeof (UINT16);
      switch (OutPublic->publicArea.parameters.eccDetail.scheme.scheme) {
        case TPM_ALG_ECDSA:
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                 += sizeof (UINT16);
          break;
        case TPM_ALG_ECDAA:
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                 += sizeof (UINT16);
          break;
        case TPM_ALG_ECSCHNORR:
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecSchnorr.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                     += sizeof (UINT16);
          break;
        case TPM_ALG_ECDH:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      OutPublic->publicArea.parameters.eccDetail.curveID    = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                               += sizeof (UINT16);
      OutPublic->publicArea.parameters.eccDetail.kdf.scheme = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                               += sizeof (UINT16);
      switch (OutPublic->publicArea.parameters.eccDetail.kdf.scheme) {
        case TPM_ALG_MGF1:
          OutPublic->publicArea.parameters.eccDetail.kdf.details.mgf1.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                             += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_108:
          OutPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_sp800_108.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                       += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_56a:
          OutPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_SP800_56a.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                                       += sizeof (UINT16);
          break;
        case TPM_ALG_KDF2:
          OutPublic->publicArea.parameters.eccDetail.kdf.details.kdf2.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          Buffer                                                             += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      break;
    default:
      return EFI_UNSUPPORTED;
  }

  // TPMU_PUBLIC_ID
  switch (OutPublic->publicArea.type) {
    case TPM_ALG_KEYEDHASH:
      OutPublic->publicArea.unique.keyedHash.size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                     += sizeof (UINT16);
      if (OutPublic->publicArea.unique.keyedHash.size > sizeof (TPMU_HA)) {
        DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - keyedHash.size error %x\n", OutPublic->publicArea.unique.keyedHash.size));
        return EFI_DEVICE_ERROR;
      }

      CopyMem (OutPublic->publicArea.unique.keyedHash.buffer, Buffer, OutPublic->publicArea.unique.keyedHash.size);
      Buffer += OutPublic->publicArea.unique.keyedHash.size;
      break;
    case TPM_ALG_SYMCIPHER:
      OutPublic->publicArea.unique.sym.size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                               += sizeof (UINT16);
      if (OutPublic->publicArea.unique.sym.size > sizeof (TPMU_HA)) {
        DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - sym.size error %x\n", OutPublic->publicArea.unique.sym.size));
        return EFI_DEVICE_ERROR;
      }

      CopyMem (OutPublic->publicArea.unique.sym.buffer, Buffer, OutPublic->publicArea.unique.sym.size);
      Buffer += OutPublic->publicArea.unique.sym.size;
      break;
    case TPM_ALG_RSA:
      OutPublic->publicArea.unique.rsa.size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                               += sizeof (UINT16);
      if (OutPublic->publicArea.unique.rsa.size > MAX_RSA_KEY_BYTES) {
        DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - rsa.size error %x\n", OutPublic->publicArea.unique.rsa.size));
        return EFI_DEVICE_ERROR;
      }

      CopyMem (OutPublic->publicArea.unique.rsa.buffer, Buffer, OutPublic->publicArea.unique.rsa.size);
      Buffer += OutPublic->publicArea.unique.rsa.size;
      break;
    case TPM_ALG_ECC:
      OutPublic->publicArea.unique.ecc.x.size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                 += sizeof (UINT16);
      if (OutPublic->publicArea.unique.ecc.x.size > MAX_ECC_KEY_BYTES) {
        DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - ecc.x.size error %x\n", OutPublic->publicArea.unique.ecc.x.size));
        return EFI_DEVICE_ERROR;
      }

      CopyMem (OutPublic->publicArea.unique.ecc.x.buffer, Buffer, OutPublic->publicArea.unique.ecc.x.size);
      Buffer                                 += OutPublic->publicArea.unique.ecc.x.size;
      OutPublic->publicArea.unique.ecc.y.size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer                                 += sizeof (UINT16);
      if (OutPublic->publicArea.unique.ecc.y.size > MAX_ECC_KEY_BYTES) {
        DEBUG ((DEBUG_ERROR, "Tpm2ReadPublic - ecc.y.size error %x\n", OutPublic->publicArea.unique.ecc.y.size));
        return EFI_DEVICE_ERROR;
      }

      CopyMem (OutPublic->publicArea.unique.ecc.y.buffer, Buffer, OutPublic->publicArea.unique.ecc.y.size);
      Buffer += OutPublic->publicArea.unique.ecc.y.size;
      break;
    default:
      return EFI_UNSUPPORTED;
  }

  CopyMem (Name->name, (UINT8 *)&RecvBuffer + sizeof (TPM2_RESPONSE_HEADER) + sizeof (UINT16) + OutPublicSize + sizeof (UINT16), NameSize);
  Name->size = NameSize;

  CopyMem (QualifiedName->name, (UINT8 *)&RecvBuffer + sizeof (TPM2_RESPONSE_HEADER) + sizeof (UINT16) + OutPublicSize + sizeof (UINT16) + NameSize + sizeof (UINT16), QualifiedNameSize);
  QualifiedName->size = QualifiedNameSize;

  return EFI_SUCCESS;
}

/**
  This command creates an object that can be loaded into a TPM using TPM2_Load()

  @param[in] ParentHandle      Handle of parent for new object.
  @param[in] AuthSession       Auth Session context
  @param[in] inSensitive       The sensitive data
  @param[in] inPublic          The public template
  @param[in] outsideInfo       Data that will be included in the creation data
  @param[in] creationPCR       PCR that will be used in creation data
  @param[out] OutPrivate       The private portion of the object
  @param[out] OutPublic        The public portion of the created object
  @param[out] CreationData     Contains a TPMS_CREATION_DATA
  @param[out] CreationHash     Digest of creationData.creationData using nameAlg of outPublic
  @param[out] CreationTicket   Ticket used by TPM2_CertifyCreation() to validate that the creation data was produced by the TPM
  @retval EFI_SUCCESS          Operation completed successfully.
  @retval EFI_DEVICE_ERROR     Unexpected device behavior.
  @retval EFI_UNSUPPORTED      Unsupported parameter.
**/
EFI_STATUS
EFIAPI
Tpm2Create(
  IN TPMI_DH_OBJECT           ParentHandle,
  IN TPMS_AUTH_COMMAND       *AuthSession,
  IN TPM2B_SENSITIVE_CREATE  *InSensitive,
  IN TPM2B_PUBLIC            *InPublic,
  IN TPM2B_DATA              *OutsideInfo,
  IN TPML_PCR_SELECTION      *CreationPCR,
  OUT TPM2B_PRIVATE          *OutPrivate,
  OUT TPM2B_PUBLIC           *OutPublic,
  OUT TPM2B_CREATION_DATA    *CreationData,
  OUT TPM2B_DIGEST           *CreationHash,
  OUT TPMT_TK_CREATION       *CreationTicket
  )
{
  EFI_STATUS              Status;
  TPM2_CREATE_COMMAND     SendBuffer;
  TPM2_CREATE_RESPONSE    RecvBuffer;
  UINT32                  SendBufferSize;
  UINT32                  RecvBufferSize;
  UINT8                   *Buffer;
  UINT8                   *PublicSizeBuffer;
  UINT32                  SessionInfoSize;
  TPM_RC                  ResponseCode;
  UINTN                   Index;
  UINT16                  InPublicSize;
  UINT16                  OutPublicSize, OutPrivateSize;
  UINT16                  CreationDataSize;
  UINT16                  CreationHashSize;
  UINT16                  NameSize;
  UINT16                  CreationTktDgstSize, u16Buf, u16Size;
  UINT16                  PublicAreaType, SchemeAlg, SymAlgorithm, BufSize, Algorithm;
  UINT32                  Count, ObjectAttributes;
  UINT32                  RespPcrSelCount;

  //
  // Construct command
  //
  SendBuffer.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  SendBuffer.Header.commandCode = SwapBytes32 (TPM_CC_Create);
  SendBuffer.ParentHandle       = SwapBytes32 (ParentHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&SendBuffer.AuthSession;

  // sessionInfoSize
  SessionInfoSize            = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer                    += SessionInfoSize;

  SendBuffer.AuthSessionSize = SwapBytes32 (SessionInfoSize);

  // InSensitive
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InSensitive->size));
  Buffer += sizeof (UINT16);

  if (InSensitive->size != 0) {
    WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InSensitive->sensitive.userAuth.size));
    Buffer += sizeof (UINT16);
    CopyMem (Buffer, InSensitive->sensitive.userAuth.buffer, InSensitive->sensitive.userAuth.size);
    Buffer += InSensitive->sensitive.userAuth.size;

    WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InSensitive->sensitive.data.size));
    Buffer += sizeof (UINT16);
    CopyMem (Buffer, InSensitive->sensitive.data.buffer, InSensitive->sensitive.data.size);
    Buffer += InSensitive->sensitive.data.size;
  }

  // InPublic
  PublicSizeBuffer = Buffer;
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->size));
  Buffer += sizeof (UINT16);

  InPublicSize = 0;
  PublicAreaType = InPublic->publicArea.type;
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (PublicAreaType));
  Buffer += sizeof (UINT16);
  InPublicSize += sizeof (UINT16);

  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.nameAlg));
  Buffer += sizeof (UINT16);
  InPublicSize += sizeof (UINT16);

  CopyMem (&ObjectAttributes, &InPublic->publicArea.objectAttributes, sizeof (ObjectAttributes));
  WriteUnaligned32 ((UINT32 *)Buffer, SwapBytes32 (ObjectAttributes));
  Buffer += sizeof (UINT32);
  InPublicSize += sizeof (UINT32);

  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.authPolicy.size));
  Buffer += sizeof (UINT16);
  InPublicSize += sizeof (UINT16);

  CopyMem (Buffer, InPublic->publicArea.authPolicy.buffer, InPublic->publicArea.authPolicy.size);
  Buffer += InPublic->publicArea.authPolicy.size;
  InPublicSize += InPublic->publicArea.authPolicy.size;

  // TPMU_PUBLIC_PARMS
  switch (PublicAreaType) {
    case TPM_ALG_KEYEDHASH:
      SchemeAlg = InPublic->publicArea.parameters.keyedHashDetail.scheme.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_HMAC:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.kdf));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    case TPM_ALG_SYMCIPHER:
      SymAlgorithm = InPublic->publicArea.parameters.symDetail.algorithm;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SymAlgorithm));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.keyBits.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.mode.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.keyBits.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.mode.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.keyBits.xor_));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    case TPM_ALG_RSA:
      SymAlgorithm = InPublic->publicArea.parameters.rsaDetail.symmetric.algorithm;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SymAlgorithm));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.mode.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.mode.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      SchemeAlg = InPublic->publicArea.parameters.rsaDetail.scheme.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_RSASSA:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.scheme.details.rsassa.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_RSAPSS:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.scheme.details.rsapss.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_OAEP:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.scheme.details.oaep.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_RSAES:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.keyBits));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);

      WriteUnaligned32 ((UINT32 *)Buffer, SwapBytes32 (InPublic->publicArea.parameters.rsaDetail.exponent));
      Buffer += sizeof (UINT32);
      InPublicSize += sizeof (UINT32);
      break;

    case TPM_ALG_ECC:
      SymAlgorithm = InPublic->publicArea.parameters.eccDetail.symmetric.algorithm;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SymAlgorithm));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.keyBits.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.mode.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.keyBits.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.mode.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      SchemeAlg = InPublic->publicArea.parameters.eccDetail.scheme.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_ECDSA:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_ECDAA:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.count));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_ECSCHNORR:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecSchnorr.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_ECDH:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.curveID));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);

      SchemeAlg = InPublic->publicArea.parameters.eccDetail.kdf.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);

      switch (SchemeAlg) {
        case TPM_ALG_MGF1:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.mgf1.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_108:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_sp800_108.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_56a:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_SP800_56a.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_KDF2:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.kdf2.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    default:
      return EFI_UNSUPPORTED;
  }

  // PUBLIC_ID
  switch (PublicAreaType) {
    case TPM_ALG_KEYEDHASH:
      BufSize = InPublic->publicArea.unique.keyedHash.size;
      if (BufSize > sizeof (TPMU_HA)) {
        return EFI_INVALID_PARAMETER;
      }
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      CopyMem (Buffer, InPublic->publicArea.unique.keyedHash.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    case TPM_ALG_SYMCIPHER:
      BufSize = InPublic->publicArea.unique.sym.size;
      if (BufSize > sizeof (TPMU_HA)) {
        return EFI_INVALID_PARAMETER;
      }
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      CopyMem (Buffer, InPublic->publicArea.unique.sym.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    case TPM_ALG_RSA:
      BufSize = InPublic->publicArea.unique.rsa.size;
      if (BufSize > MAX_RSA_KEY_BYTES) {
        return EFI_INVALID_PARAMETER;
      }
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      CopyMem (Buffer, InPublic->publicArea.unique.rsa.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    case TPM_ALG_ECC:
      BufSize = InPublic->publicArea.unique.ecc.x.size;
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_INVALID_PARAMETER;
      }
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      CopyMem (Buffer, InPublic->publicArea.unique.ecc.x.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;

      BufSize = InPublic->publicArea.unique.ecc.y.size;
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_INVALID_PARAMETER;
      }
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      CopyMem (Buffer, InPublic->publicArea.unique.ecc.y.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    default:
      return EFI_UNSUPPORTED;
  }

  // Patch InPublic.size with actually-serialized length
  WriteUnaligned16 ((UINT16 *)PublicSizeBuffer, SwapBytes16 (InPublicSize));

  // OutsideInfo
  BufSize = OutsideInfo->size;
  if (BufSize > sizeof (TPMT_HA)) {
    return EFI_INVALID_PARAMETER;
  }
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
  Buffer += sizeof (UINT16);
  CopyMem (Buffer, OutsideInfo->buffer, BufSize);
  Buffer += BufSize;

  // CreationPCR
  Count = CreationPCR->count;
  WriteUnaligned32 ((UINT32 *)Buffer, SwapBytes32 (Count));
  Buffer += sizeof (UINT32);

  for (Index = 0; Index < Count; Index++) {
    WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (CreationPCR->pcrSelections[Index].hash));
    Buffer += sizeof (UINT16);
    *Buffer = CreationPCR->pcrSelections[Index].sizeofSelect;
    Buffer++;
    CopyMem (Buffer, CreationPCR->pcrSelections[Index].pcrSelect, CreationPCR->pcrSelections[Index].sizeofSelect);
    Buffer += CreationPCR->pcrSelections[Index].sizeofSelect;
  }

  SendBufferSize              = (UINT32)(Buffer - (UINT8 *)&SendBuffer);
  SendBuffer.Header.paramSize = SwapBytes32 (SendBufferSize);

  //
  // send Tpm command
  //
  RecvBufferSize = sizeof (RecvBuffer);
  Status         = Tpm2SubmitCommand (SendBufferSize, (UINT8 *)&SendBuffer, &RecvBufferSize, (UINT8 *)&RecvBuffer);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - Tpm2SubmitCommand() Status Error - %r\n", Status));
    return Status;
  }
  DEBUG ((DEBUG_INFO, "TPM2Create - Tpm2SubmitCommand() Succeeded\n"));

  if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - RecvBufferSize Error - %x\n", RecvBufferSize));
    return EFI_DEVICE_ERROR;
  }

  ResponseCode = SwapBytes32 (RecvBuffer.Header.responseCode);
  if (ResponseCode != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - responseCode - %x\n", ResponseCode));
    return EFI_DEVICE_ERROR;
  }
  DEBUG ((DEBUG_INFO, "TPM2Create - TPM_RC_SUCCESS\n"));

  //
  // Basic check
  //
  Buffer         = (UINT8 *)&RecvBuffer.OutPrivate.size;
  OutPrivateSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer        += sizeof (UINT16);
  if (OutPrivateSize > sizeof (TPM2B_PRIVATE)) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - OutPrivateSize error %x\n", OutPrivateSize));
    return EFI_DEVICE_ERROR;
  }
  Buffer += OutPrivateSize;

  OutPublicSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (OutPublicSize > sizeof (TPMT_PUBLIC)) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - OutPublicSize error %x\n", OutPublicSize));
    return EFI_DEVICE_ERROR;
  }
  Buffer += OutPublicSize;

  CreationDataSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (CreationDataSize > sizeof (TPMS_CREATION_DATA)) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - CreationDataSize error %x\n", CreationDataSize));
    return EFI_DEVICE_ERROR;
  }
  Buffer += CreationDataSize;

  CreationHashSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (CreationHashSize > sizeof (TPMU_HA)) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - CreationHashSize error %x\n", CreationHashSize));
    return EFI_DEVICE_ERROR;
  }

  // CreationHash bytes + TPM_ST(2) + TPMI_RH_HIERARCHY(4)
  Buffer += CreationHashSize + sizeof (UINT16) + sizeof (UINT32);

  CreationTktDgstSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (CreationTktDgstSize > sizeof (TPMU_HA)) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - CreationTktDgstSize error %x\n", CreationTktDgstSize));
    return EFI_DEVICE_ERROR;
  }
  Buffer += CreationTktDgstSize;

  NameSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (NameSize > sizeof (TPMU_NAME)) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - NameSize error %x\n", NameSize));
    return EFI_DEVICE_ERROR;
  }

  //
  // Return the response
  //

  // OutPrivate
  Buffer           = (UINT8 *)&RecvBuffer.OutPrivate.size;
  OutPrivateSize   = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  OutPrivate->size = OutPrivateSize;
  Buffer          += sizeof (UINT16);
  CopyMem (OutPrivate->buffer, Buffer, OutPrivateSize);
  Buffer          += OutPrivateSize;

  // OutPublic
  OutPublic->size = OutPublicSize;
  Buffer         += sizeof (UINT16);

  PublicAreaType = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  OutPublic->publicArea.type = PublicAreaType;
  Buffer += sizeof (UINT16);

  OutPublic->publicArea.nameAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);

  ObjectAttributes = SwapBytes32 (ReadUnaligned32 ((UINT32 *)Buffer));
  CopyMem (&OutPublic->publicArea.objectAttributes, &ObjectAttributes, sizeof (ObjectAttributes));
  Buffer += sizeof (UINT32);

  BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  OutPublic->publicArea.authPolicy.size = BufSize;
  Buffer += sizeof (UINT16);
  if (BufSize > sizeof (TPMU_HA)) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - authPolicy.size error %x\n", BufSize));
    return EFI_DEVICE_ERROR;
  }
  CopyMem (OutPublic->publicArea.authPolicy.buffer, Buffer, BufSize);
  Buffer += BufSize;

  // TPMU_PUBLIC_PARMS
  switch (PublicAreaType) {
    case TPM_ALG_KEYEDHASH:
      SchemeAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.keyedHashDetail.scheme.scheme = SchemeAlg;
      Buffer += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_HMAC:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.kdf = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    case TPM_ALG_SYMCIPHER:
      SymAlgorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.symDetail.algorithm = SymAlgorithm;
      Buffer += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.symDetail.keyBits.aes = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.symDetail.mode.aes = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.symDetail.keyBits.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.symDetail.mode.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.symDetail.keyBits.xor_ = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    case TPM_ALG_RSA:
      SymAlgorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.rsaDetail.symmetric.algorithm = SymAlgorithm;
      Buffer += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.aes = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.symmetric.mode.aes = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.symmetric.mode.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      SchemeAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.rsaDetail.scheme.scheme = SchemeAlg;
      Buffer += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_RSASSA:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.scheme.details.rsassa.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_RSAPSS:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.scheme.details.rsapss.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_OAEP:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.scheme.details.oaep.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_RSAES:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      u16Buf = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.rsaDetail.keyBits = u16Buf;
      Buffer += sizeof (UINT16);
      OutPublic->publicArea.parameters.rsaDetail.exponent = SwapBytes32 (ReadUnaligned32 ((UINT32 *)Buffer));
      Buffer += sizeof (UINT32);
      break;

    case TPM_ALG_ECC:
      SymAlgorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.eccDetail.symmetric.algorithm = SymAlgorithm;
      Buffer += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.symmetric.keyBits.aes = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.symmetric.mode.aes = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.symmetric.keyBits.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.symmetric.mode.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      SchemeAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.eccDetail.scheme.scheme = SchemeAlg;
      Buffer += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_ECDSA:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_ECDAA:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          u16Buf = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.count = u16Buf;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_ECSCHNORR:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecSchnorr.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_ECDH:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      u16Buf = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.eccDetail.curveID = u16Buf;
      Buffer += sizeof (UINT16);

      SchemeAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.eccDetail.kdf.scheme = SchemeAlg;
      Buffer += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_MGF1:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.kdf.details.mgf1.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_108:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_sp800_108.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_56a:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_SP800_56a.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_KDF2:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.kdf.details.kdf2.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    default:
      return EFI_UNSUPPORTED;
  }

  // TPMU_PUBLIC_ID
  switch (PublicAreaType) {
    case TPM_ALG_KEYEDHASH:
      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.keyedHash.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > sizeof (TPMU_HA)) {
        DEBUG ((DEBUG_ERROR, "TPM2Create - keyedHash.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.keyedHash.buffer, Buffer, u16Size);
      Buffer += u16Size;
      break;

    case TPM_ALG_SYMCIPHER:
      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.sym.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > sizeof (TPMU_HA)) {
        DEBUG ((DEBUG_ERROR, "TPM2Create - sym.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.sym.buffer, Buffer, u16Size);
      Buffer += u16Size;
      break;

    case TPM_ALG_RSA:
      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.rsa.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > MAX_RSA_KEY_BYTES) {
        DEBUG ((DEBUG_ERROR, "TPM2Create - rsa.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.rsa.buffer, Buffer, u16Size);
      Buffer += u16Size;
      break;

    case TPM_ALG_ECC:
      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.ecc.x.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > MAX_ECC_KEY_BYTES) {
        DEBUG ((DEBUG_ERROR, "TPM2Create - ecc.x.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.ecc.x.buffer, Buffer, u16Size);
      Buffer += u16Size;

      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.ecc.y.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > MAX_ECC_KEY_BYTES) {
        DEBUG ((DEBUG_ERROR, "TPM2Create - ecc.y.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.ecc.y.buffer, Buffer, u16Size);
      Buffer += u16Size;
      break;

    default:
      return EFI_UNSUPPORTED;
  }

  //
  // CreationData
  //
  CreationData->size = CreationDataSize;
  Buffer            += sizeof (UINT16);
  RespPcrSelCount = SwapBytes32 (ReadUnaligned32 ((UINT32 *)Buffer));
  CreationData->creationData.pcrSelect.count = RespPcrSelCount;
  Buffer += sizeof (UINT32);

  if (RespPcrSelCount > HASH_COUNT) {
    DEBUG ((DEBUG_ERROR, "TPM2Create - pcrSelect.count error %x\n", RespPcrSelCount));
    return EFI_DEVICE_ERROR;
  }

  for (Index = 0; Index < RespPcrSelCount; Index++) {
    CreationData->creationData.pcrSelect.pcrSelections[Index].hash =
      SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
    Buffer += sizeof (UINT16);

    CreationData->creationData.pcrSelect.pcrSelections[Index].sizeofSelect = *Buffer;
    Buffer++;

    if (CreationData->creationData.pcrSelect.pcrSelections[Index].sizeofSelect > PCR_SELECT_MAX) {
      return EFI_DEVICE_ERROR;
    }
    CopyMem (
      CreationData->creationData.pcrSelect.pcrSelections[Index].pcrSelect,
      Buffer,
      CreationData->creationData.pcrSelect.pcrSelections[Index].sizeofSelect
      );
    Buffer += CreationData->creationData.pcrSelect.pcrSelections[Index].sizeofSelect;
  }

  // creationData.pcrDigest
  u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  CreationData->creationData.pcrDigest.size = u16Size;
  Buffer += sizeof (UINT16);
  if (u16Size > sizeof (TPMU_HA)) {
    return EFI_DEVICE_ERROR;
  }
  CopyMem (CreationData->creationData.pcrDigest.buffer, Buffer, u16Size);
  Buffer += u16Size;

  // creationData.locality (1 byte)
  CopyMem (&CreationData->creationData.locality, Buffer, 1);
  Buffer++;

  // creationData.parentNameAlg
  CreationData->creationData.parentNameAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);

  // creationData.parentName
  u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  CreationData->creationData.parentName.size = u16Size;
  Buffer += sizeof (UINT16);
  if (u16Size > sizeof (TPMU_NAME)) {
    return EFI_DEVICE_ERROR;
  }
  CopyMem (CreationData->creationData.parentName.name, Buffer, u16Size);
  Buffer += u16Size;

  // creationData.parentQualifiedName
  u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  CreationData->creationData.parentQualifiedName.size = u16Size;
  Buffer += sizeof (UINT16);
  if (u16Size > sizeof (TPMU_NAME)) {
    return EFI_DEVICE_ERROR;
  }
  CopyMem (CreationData->creationData.parentQualifiedName.name, Buffer, u16Size);
  Buffer += u16Size;

  // creationData.outsideInfo
  u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  CreationData->creationData.outsideInfo.size = u16Size;
  Buffer += sizeof (UINT16);
  if (u16Size > sizeof (TPMT_HA)) {
    return EFI_DEVICE_ERROR;
  }
  CopyMem (CreationData->creationData.outsideInfo.buffer, Buffer, u16Size);
  Buffer += u16Size;

  //
  // CreationHash
  //
  u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  CreationHash->size = u16Size;
  Buffer += sizeof (UINT16);
  if (u16Size > sizeof (TPMT_HA)) {
    return EFI_DEVICE_ERROR;
  }
  CopyMem (CreationHash->buffer, Buffer, u16Size);
  Buffer += u16Size;

  //
  // CreationTicket
  //
  CreationTicket->tag = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);

  CreationTicket->hierarchy = SwapBytes32 (ReadUnaligned32 ((UINT32 *)Buffer));
  Buffer += sizeof (UINT32);

  u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  CreationTicket->digest.size = u16Size;
  Buffer += sizeof (UINT16);
  if (u16Size > sizeof (TPMU_HA)) {
    return EFI_DEVICE_ERROR;
  }
  CopyMem (CreationTicket->digest.buffer, Buffer, u16Size);
  Buffer += u16Size;

  return EFI_SUCCESS;
}

/**
  This command is used to load objects into the TPM.

  @param[in] ParentHandle      Handle of parent for new object.
  @param[in] AuthSession       Auth Session context
  @param[in] InPrivate         The private portion of the object
  @param[in] InPublic          The public portion of the created object
  @param[out] ObjectHandle     Handle of type TPM_HT_TRANSIENT for the loaded object 
  @param[out] Name             Name of the loaded object 
  @retval EFI_SUCCESS          Operation completed successfully.
  @retval EFI_DEVICE_ERROR     Unexpected device behavior.
  @retval EFI_UNSUPPORTED      Unsupported parameter.
**/
EFI_STATUS
EFIAPI
Tpm2Load(
  IN TPMI_DH_OBJECT           ParentHandle,
  IN TPMS_AUTH_COMMAND       *AuthSession,
  IN TPM2B_PRIVATE           *InPrivate,
  IN TPM2B_PUBLIC            *InPublic,
  OUT TPM_HANDLE             *ObjectHandle,
  OUT TPM2B_NAME             *Name
  )
{
  EFI_STATUS                    Status;
  TPM2_LOAD_COMMAND             SendBuffer;
  TPM2_LOAD_RESPONSE            RecvBuffer;
  UINT32                        SendBufferSize;
  UINT32                        RecvBufferSize;
  UINT8                         *Buffer;
  UINT8                         *PublicSizeBuffer;
  UINT32                        SessionInfoSize;
  TPM_RC                        ResponseCode;
  UINT16                        InPublicSize, InPrivateSize;
  UINT16                        NameSize;
  UINT16                        PublicAreaType, SchemeAlg, SymAlgorithm, BufSize;
  UINT32                        ObjectAttributes;

  //
  // Construct command
  //
  SendBuffer.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  SendBuffer.Header.commandCode = SwapBytes32 (TPM_CC_Load);
  SendBuffer.ParentHandle       = SwapBytes32 (ParentHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&SendBuffer.AuthSession;

  // sessionInfoSize
  SessionInfoSize            = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer                    += SessionInfoSize;

  SendBuffer.AuthSessionSize = SwapBytes32 (SessionInfoSize);

  // InPrivate
  InPrivateSize = InPrivate->size;
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPrivateSize));
  Buffer += sizeof (UINT16);
  CopyMem (Buffer, InPrivate->buffer, InPrivateSize);
  Buffer += InPrivateSize;

  // InPublic
  PublicSizeBuffer = Buffer;
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->size));
  Buffer += sizeof (UINT16);

  InPublicSize = 0;

  // PublicAreaType stays in host order; only swapped on write
  PublicAreaType = InPublic->publicArea.type;
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (PublicAreaType));
  Buffer += sizeof (UINT16);
  InPublicSize += sizeof (UINT16);

  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.nameAlg));
  Buffer += sizeof (UINT16);
  InPublicSize += sizeof (UINT16);

  CopyMem (&ObjectAttributes, &InPublic->publicArea.objectAttributes, sizeof (ObjectAttributes));
  WriteUnaligned32 ((UINT32 *)Buffer, SwapBytes32 (ObjectAttributes));
  Buffer += sizeof (UINT32);
  InPublicSize += sizeof (UINT32);

  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.authPolicy.size));
  Buffer += sizeof (UINT16);
  InPublicSize += sizeof (UINT16);

  CopyMem (Buffer, InPublic->publicArea.authPolicy.buffer, InPublic->publicArea.authPolicy.size);
  Buffer += InPublic->publicArea.authPolicy.size;
  InPublicSize += InPublic->publicArea.authPolicy.size;

  // TPMU_PUBLIC_PARMS
  switch (PublicAreaType) {
    case TPM_ALG_KEYEDHASH:
      SchemeAlg = InPublic->publicArea.parameters.keyedHashDetail.scheme.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_HMAC:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.kdf));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    case TPM_ALG_SYMCIPHER:
      SymAlgorithm = InPublic->publicArea.parameters.symDetail.algorithm;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SymAlgorithm));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.keyBits.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.mode.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.keyBits.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.mode.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.keyBits.xor_));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    case TPM_ALG_RSA:
      SymAlgorithm = InPublic->publicArea.parameters.rsaDetail.symmetric.algorithm;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SymAlgorithm));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);

      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.mode.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.mode.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      SchemeAlg = InPublic->publicArea.parameters.rsaDetail.scheme.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_RSASSA:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.scheme.details.rsassa.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_RSAPSS:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.scheme.details.rsapss.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_OAEP:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.scheme.details.oaep.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_RSAES:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.keyBits));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);

      WriteUnaligned32 ((UINT32 *)Buffer, SwapBytes32 (InPublic->publicArea.parameters.rsaDetail.exponent));
      Buffer += sizeof (UINT32);
      InPublicSize += sizeof (UINT32);
      break;

    case TPM_ALG_ECC:
      SymAlgorithm = InPublic->publicArea.parameters.eccDetail.symmetric.algorithm;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SymAlgorithm));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.keyBits.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.mode.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.keyBits.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.mode.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      SchemeAlg = InPublic->publicArea.parameters.eccDetail.scheme.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_ECDSA:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_ECDAA:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.count));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_ECSCHNORR:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecSchnorr.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_ECDH:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.curveID));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);

      SchemeAlg = InPublic->publicArea.parameters.eccDetail.kdf.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);

      switch (SchemeAlg) {
        case TPM_ALG_MGF1:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.mgf1.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_108:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_sp800_108.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_56a:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_SP800_56a.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_KDF2:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.kdf2.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    default:
      return EFI_UNSUPPORTED;
  }

  // PUBLIC_ID
  switch (PublicAreaType) {
    case TPM_ALG_KEYEDHASH:
      BufSize = InPublic->publicArea.unique.keyedHash.size;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      if (BufSize > sizeof (TPMU_HA)) {
        return EFI_INVALID_PARAMETER;
      }
      CopyMem (Buffer, InPublic->publicArea.unique.keyedHash.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    case TPM_ALG_SYMCIPHER:
      BufSize = InPublic->publicArea.unique.sym.size;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      if (BufSize > sizeof (TPMU_HA)) {
        return EFI_INVALID_PARAMETER;
      }
      CopyMem (Buffer, InPublic->publicArea.unique.sym.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    case TPM_ALG_RSA:
      BufSize = InPublic->publicArea.unique.rsa.size;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      if (BufSize > MAX_RSA_KEY_BYTES) {
        return EFI_INVALID_PARAMETER;
      }
      CopyMem (Buffer, InPublic->publicArea.unique.rsa.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    case TPM_ALG_ECC:
      BufSize = InPublic->publicArea.unique.ecc.x.size;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_INVALID_PARAMETER;
      }
      CopyMem (Buffer, InPublic->publicArea.unique.ecc.x.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;

      BufSize = InPublic->publicArea.unique.ecc.y.size;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_INVALID_PARAMETER;
      }
      CopyMem (Buffer, InPublic->publicArea.unique.ecc.y.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    default:
      return EFI_UNSUPPORTED;
  }

  // Modify InPublic.size
  WriteUnaligned16 ((UINT16 *)PublicSizeBuffer, SwapBytes16 (InPublicSize));

  SendBufferSize              = (UINT32)(Buffer - (UINT8 *)&SendBuffer);
  SendBuffer.Header.paramSize = SwapBytes32 (SendBufferSize);

  //
  // send Tpm command
  //
  RecvBufferSize = sizeof (RecvBuffer);
  Status         = Tpm2SubmitCommand (SendBufferSize, (UINT8 *)&SendBuffer, &RecvBufferSize, (UINT8 *)&RecvBuffer);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "TPM2Load - Tpm2SubmitCommand() Status Error - %r\n", Status));
    return Status;
  }
  DEBUG ((DEBUG_INFO, "TPM2Load - Tpm2SubmitCommand() Succeeded\n"));

  if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
    DEBUG ((DEBUG_ERROR, "TPM2Load - RecvBufferSize Error - %x\n", RecvBufferSize));
    return EFI_DEVICE_ERROR;
  }

  ResponseCode = SwapBytes32 (RecvBuffer.Header.responseCode);
  if (ResponseCode != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "TPM2Load - responseCode - %x\n", ResponseCode));
    return EFI_DEVICE_ERROR;
  }
  DEBUG ((DEBUG_INFO, "TPM2Load - TPM_RC_SUCCESS\n"));

  //
  // Return the response
  //
  // Return ObjectHandle
  Buffer = (UINT8 *)&RecvBuffer.ObjectHandle;
  *ObjectHandle = SwapBytes32 (ReadUnaligned32 ((UINT32 *)Buffer));

  //
  // Basic check + return Name
  //
  Buffer = (UINT8 *)&RecvBuffer.Name.size;
  NameSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (NameSize > sizeof (TPMU_NAME)) {
    DEBUG ((DEBUG_ERROR, "TPM2Load - Name size error %x\n", NameSize));
    return EFI_DEVICE_ERROR;
  }
  Name->size = NameSize;
  CopyMem (Name->name, Buffer, NameSize);
  Buffer += NameSize;

  return EFI_SUCCESS;
}

/**
  This command is used to calculate HMAC .

  @param[in] ObjectHandle      Handle of an object.
  @param[in] AuthSession       Auth Session context
  @param[in] Buffer            Data
  @param[in] HashAlg           Hash algorithm
  @param[out] OutHMAC          output Digest
  @retval EFI_SUCCESS          Operation completed successfully.
  @retval EFI_DEVICE_ERROR     Unexpected device behavior.
  @retval EFI_UNSUPPORTED      Unsupported parameter.
**/
EFI_STATUS
EFIAPI
Tpm2HMAC(
  IN TPMI_DH_OBJECT           ObjectHandle,
  IN TPMS_AUTH_COMMAND       *AuthSession,
  IN TPM2B_MAX_BUFFER        *InBuffer,
  IN TPMI_ALG_HASH            HashAlg,
  OUT TPM2B_DIGEST           *OutHMAC
  )
{
  EFI_STATUS                    Status;
  TPM2_HMAC_COMMAND             SendBuffer;
  TPM2_HMAC_RESPONSE            RecvBuffer;
  UINT32                        SendBufferSize;
  UINT32                        RecvBufferSize;
  UINT8                         *Buffer;
  UINT32                        SessionInfoSize;
  TPM_RC                        ResponseCode;
  UINT16                        BufferSize;

  //
  // Construct command
  //
  SendBuffer.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  SendBuffer.Header.commandCode = SwapBytes32 (TPM_CC_HMAC);
  SendBuffer.ObjectHandle       = SwapBytes32 (ObjectHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&SendBuffer.AuthSession;

  // sessionInfoSize
  SessionInfoSize            = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer                    += SessionInfoSize;

  SendBuffer.AuthSessionSize = SwapBytes32 (SessionInfoSize);

  // InBuffer
  BufferSize = InBuffer->size;
  if (BufferSize > MAX_DIGEST_BUFFER) {
    return EFI_UNSUPPORTED;
  }
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufferSize));
  Buffer += sizeof (UINT16);
  CopyMem (Buffer, InBuffer->buffer, BufferSize);
  Buffer += BufferSize;

  // HashAlg
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (HashAlg));
  Buffer += sizeof (UINT16);

  SendBufferSize              = (UINT32)(Buffer - (UINT8 *)&SendBuffer);
  SendBuffer.Header.paramSize = SwapBytes32 (SendBufferSize);

  //
  // send Tpm command
  //
  RecvBufferSize = sizeof (RecvBuffer);
  Status         = Tpm2SubmitCommand (SendBufferSize, (UINT8 *)&SendBuffer, &RecvBufferSize, (UINT8 *)&RecvBuffer);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "Tpm2HMAC - Tpm2SubmitCommand() Status Error - %r\n", Status));
    return Status;
  }
  DEBUG ((DEBUG_INFO, "Tpm2HMAC - Tpm2SubmitCommand() Succeeded\n"));

  if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
    DEBUG ((DEBUG_ERROR, "Tpm2HMAC - RecvBufferSize Error - %x\n", RecvBufferSize));
    return EFI_DEVICE_ERROR;
  }

  ResponseCode = SwapBytes32 (RecvBuffer.Header.responseCode);
  if (ResponseCode != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "Tpm2HMAC - responseCode - %x\n", ResponseCode));
    return EFI_DEVICE_ERROR;
  }
  DEBUG ((DEBUG_INFO, "Tpm2HMAC - TPM_RC_SUCCESS\n"));

  //
  // Return the HMAC
  //
  Buffer = (UINT8 *)&RecvBuffer.OutHMAC;
  OutHMAC->size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (OutHMAC->size > sizeof (TPMU_HA)) {
    return EFI_DEVICE_ERROR;
  }
  CopyMem (OutHMAC->buffer, Buffer, OutHMAC->size);
  Buffer += OutHMAC->size;

  return EFI_SUCCESS;
}


/**
  This command is used to calculate signature .

  @param[in] ObjectHandle      Handle of an object.
  @param[in] AuthSession       Auth Session context
  @param[in] Digest            Digest to be signed
  @param[in] InScheme          Signing scheme to use if the scheme for keyHandle is TPM_ALG_NULL
  @param[in] Validation        Proof that digest was created by the TPM
  @param[out] Signature        The signature
  @retval EFI_SUCCESS          Operation completed successfully.
  @retval EFI_DEVICE_ERROR     Unexpected device behavior.
  @retval EFI_UNSUPPORTED      Unsupported parameter.
**/
EFI_STATUS
EFIAPI
Tpm2Sign(
  IN TPMI_DH_OBJECT          ObjectHandle,
  IN TPMS_AUTH_COMMAND       *AuthSession,
  IN TPM2B_DIGEST            *Digest,
  IN TPMT_SIG_SCHEME         *InScheme,
  IN TPMT_TK_HASHCHECK       *Validation,
  OUT TPMT_SIGNATURE         *Signature
  )
{
  EFI_STATUS                    Status;
  TPM2_SIGN_COMMAND             SendBuffer;
  TPM2_SIGN_RESPONSE            RecvBuffer;
  UINT32                        SendBufferSize;
  UINT32                        RecvBufferSize;
  UINT8                         *Buffer;
  UINT32                        SessionInfoSize;
  TPM_RC                        ResponseCode;
  UINT16                        BufferSize;
  UINT16                        SchemeAlg, BufSize, SigAlg;

  //
  // Construct command
  //
  SendBuffer.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  SendBuffer.Header.commandCode = SwapBytes32 (TPM_CC_Sign);
  SendBuffer.ObjectHandle       = SwapBytes32 (ObjectHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&SendBuffer.AuthSession;

  // sessionInfoSize
  SessionInfoSize            = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer                    += SessionInfoSize;

  SendBuffer.AuthSessionSize = SwapBytes32 (SessionInfoSize);

  // Digest
  BufferSize = Digest->size;
  if (BufferSize > sizeof (TPMU_HA)) {
    return EFI_UNSUPPORTED;
  }
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufferSize));
  Buffer += sizeof (UINT16);
  CopyMem (Buffer, Digest->buffer, BufferSize);
  Buffer += BufferSize;

  // TPMT_SIG_SCHEME
  SchemeAlg = InScheme->scheme;
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
  Buffer += sizeof (UINT16);
  switch (SchemeAlg) {
    case TPM_ALG_RSASSA:
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InScheme->details.rsassa.hashAlg));
      Buffer += sizeof (UINT16);
      break;
    case TPM_ALG_RSAPSS:
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InScheme->details.rsapss.hashAlg));
      Buffer += sizeof (UINT16);
      break;
    case TPM_ALG_ECDSA:
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InScheme->details.ecdsa.hashAlg));
      Buffer += sizeof (UINT16);
      break;
    case TPM_ALG_ECDAA:
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InScheme->details.ecdaa.hashAlg));
      Buffer += sizeof (UINT16);
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InScheme->details.ecdaa.count));
      Buffer += sizeof (UINT16);
      break;
    case TPM_ALG_ECSCHNORR:
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InScheme->details.ecSchnorr.hashAlg));
      Buffer += sizeof (UINT16);
      break;
    case TPM_ALG_HMAC:
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InScheme->details.hmac.hashAlg));
      Buffer += sizeof (UINT16);
      break;
    case TPM_ALG_NULL:
      break;
    default:
      return EFI_UNSUPPORTED;
  }

  // TPMT_TK_HASHCHECK
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (Validation->tag));
  Buffer += sizeof (UINT16);
  WriteUnaligned32 ((UINT32 *)Buffer, SwapBytes32 (Validation->hierarchy));
  Buffer += sizeof (UINT32);

  BufSize = Validation->digest.size;
  if (BufSize > sizeof (TPMU_HA)) {
    return EFI_INVALID_PARAMETER;
  }
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
  Buffer += sizeof (UINT16);
  CopyMem (Buffer, Validation->digest.buffer, BufSize);
  Buffer += BufSize;

  ///////////////////////////////////////
  SendBufferSize              = (UINT32)(Buffer - (UINT8 *)&SendBuffer);
  SendBuffer.Header.paramSize = SwapBytes32 (SendBufferSize);

  //
  // send Tpm command
  //
  RecvBufferSize = sizeof (RecvBuffer);
  Status         = Tpm2SubmitCommand (SendBufferSize, (UINT8 *)&SendBuffer, &RecvBufferSize, (UINT8 *)&RecvBuffer);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "Tpm2Sign - Tpm2SubmitCommand() Status Error - %r\n", Status));
    return Status;
  }
  DEBUG ((DEBUG_INFO, "Tpm2Sign - Tpm2SubmitCommand() Succeeded\n"));

  if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
    DEBUG ((DEBUG_ERROR, "Tpm2Sign - RecvBufferSize Error - %x\n", RecvBufferSize));
    return EFI_DEVICE_ERROR;
  }

  ResponseCode = SwapBytes32 (RecvBuffer.Header.responseCode);
  if (ResponseCode != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "Tpm2Sign - responseCode - %x\n", ResponseCode));
    return EFI_DEVICE_ERROR;
  }
  DEBUG ((DEBUG_INFO, "Tpm2Sign - TPM_RC_SUCCESS\n"));

  //
  // Return the Signature
  //
  Buffer = (UINT8 *)&RecvBuffer.Signature;
  SigAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Signature->sigAlg = SigAlg;
  Buffer += sizeof (UINT16);

  switch (SigAlg) {
    case TPM_ALG_RSASSA:
      Signature->signature.rsassa.hash = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer += sizeof (UINT16);
      BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Signature->signature.rsassa.sig.size = BufSize;
      Buffer += sizeof (UINT16);
      if (BufSize > MAX_RSA_KEY_BYTES) {
        return EFI_DEVICE_ERROR;
      }
      CopyMem (Signature->signature.rsassa.sig.buffer, Buffer, BufSize);
      Buffer += BufSize;
      break;
    case TPM_ALG_RSAPSS:
      Signature->signature.rsapss.hash = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer += sizeof (UINT16);
      BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Signature->signature.rsapss.sig.size = BufSize;
      Buffer += sizeof (UINT16);
      if (BufSize > MAX_RSA_KEY_BYTES) {
        return EFI_DEVICE_ERROR;
      }
      CopyMem (Signature->signature.rsapss.sig.buffer, Buffer, BufSize);
      Buffer += BufSize;
      break;
    case TPM_ALG_ECDSA:
      Signature->signature.ecdsa.hash = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer += sizeof (UINT16);

      BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Signature->signature.ecdsa.signatureR.size = BufSize;
      Buffer += sizeof (UINT16);
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_DEVICE_ERROR;
      }
      CopyMem (Signature->signature.ecdsa.signatureR.buffer, Buffer, BufSize);
      Buffer += BufSize;

      BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Signature->signature.ecdsa.signatureS.size = BufSize;
      Buffer += sizeof (UINT16);
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_DEVICE_ERROR;
      }
      CopyMem (Signature->signature.ecdsa.signatureS.buffer, Buffer, BufSize);
      Buffer += BufSize;
      break;
    case TPM_ALG_ECDAA:
      Signature->signature.ecdaa.hash = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer += sizeof (UINT16);

      BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Signature->signature.ecdaa.signatureR.size = BufSize;
      Buffer += sizeof (UINT16);
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_DEVICE_ERROR;
      }
      CopyMem (Signature->signature.ecdaa.signatureR.buffer, Buffer, BufSize);
      Buffer += BufSize;

      BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Signature->signature.ecdaa.signatureS.size = BufSize;
      Buffer += sizeof (UINT16);
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_DEVICE_ERROR;
      }
      CopyMem (Signature->signature.ecdaa.signatureS.buffer, Buffer, BufSize);
      Buffer += BufSize;
      break;
    case TPM_ALG_ECSCHNORR:
      Signature->signature.ecschnorr.hash = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer += sizeof (UINT16);

      BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Signature->signature.ecschnorr.signatureR.size = BufSize;
      Buffer += sizeof (UINT16);
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_DEVICE_ERROR;
      }
      CopyMem (Signature->signature.ecschnorr.signatureR.buffer, Buffer, BufSize);
      Buffer += BufSize;

      BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Signature->signature.ecschnorr.signatureS.size = BufSize;
      Buffer += sizeof (UINT16);
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_DEVICE_ERROR;
      }
      CopyMem (Signature->signature.ecschnorr.signatureS.buffer, Buffer, BufSize);
      Buffer += BufSize;
      break;
    case TPM_ALG_HMAC:
      Signature->signature.hmac.hashAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      Buffer += sizeof (UINT16);
      switch (Signature->signature.hmac.hashAlg) {
        case TPM_ALG_SHA1:
          CopyMem (Signature->signature.hmac.digest.sha1, Buffer, SHA1_DIGEST_SIZE);
          Buffer += SHA1_DIGEST_SIZE;
          break;
        case TPM_ALG_SHA256:
          CopyMem (Signature->signature.hmac.digest.sha256, Buffer, SHA256_DIGEST_SIZE);
          Buffer += SHA256_DIGEST_SIZE;
          break;
        case TPM_ALG_SM3_256:
          CopyMem (Signature->signature.hmac.digest.sm3_256, Buffer, SM3_256_DIGEST_SIZE);
          Buffer += SM3_256_DIGEST_SIZE;
          break;
        case TPM_ALG_SHA384:
          CopyMem (Signature->signature.hmac.digest.sha384, Buffer, SHA384_DIGEST_SIZE);
          Buffer += SHA384_DIGEST_SIZE;
          break;
        case TPM_ALG_SHA512:
          CopyMem (Signature->signature.hmac.digest.sha512, Buffer, SHA512_DIGEST_SIZE);
          Buffer += SHA512_DIGEST_SIZE;
	      break;
		default:  
	      break;
	  }
	  break;
    case TPM_ALG_NULL:
      break;
    default:
      return EFI_UNSUPPORTED;
  }
  return EFI_SUCCESS;
}

/**
  This command returns the data in a loaded Sealed Data Object.

  @param[in]  ItemHandle       Handle of a loaded data object 
  @param[in]  AuthSession      Auth Session context
  @param[out] OutData          Unsealed data
  @retval EFI_SUCCESS          Operation completed successfully.
  @retval EFI_DEVICE_ERROR     Unexpected device behavior.
  @retval EFI_UNSUPPORTED      Unsupported parameter.
**/
EFI_STATUS
EFIAPI
Tpm2Unseal(
  IN TPMI_DH_OBJECT           ItemHandle,
  IN TPMS_AUTH_COMMAND       *AuthSession,
  OUT TPM2B_SENSITIVE_DATA   *OutData
  )
{
  EFI_STATUS                    Status;
  TPM2_UNSEAL_COMMAND           SendBuffer;
  TPM2_UNSEAL_RESPONSE          RecvBuffer;
  UINT32                        SendBufferSize;
  UINT32                        RecvBufferSize;
  UINT8                         *Buffer;
  UINT32                        SessionInfoSize;
  TPM_RC                        ResponseCode;
  UINT16                        u16Size;

  //
  // Construct command
  //
  SendBuffer.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  SendBuffer.Header.commandCode = SwapBytes32 (TPM_CC_Unseal);
  SendBuffer.ItemHandle         = SwapBytes32 (ItemHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&SendBuffer.AuthSession;

  // sessionInfoSize
  SessionInfoSize            = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer                    += SessionInfoSize;

  SendBuffer.AuthSessionSize = SwapBytes32 (SessionInfoSize);

  SendBufferSize              = (UINT32)(Buffer - (UINT8 *)&SendBuffer);
  SendBuffer.Header.paramSize = SwapBytes32 (SendBufferSize);

  //
  // send Tpm command
  //
  RecvBufferSize = sizeof (RecvBuffer);
  Status         = Tpm2SubmitCommand (SendBufferSize, (UINT8 *)&SendBuffer, &RecvBufferSize, (UINT8 *)&RecvBuffer);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "Tpm2Unseal - Tpm2SubmitCommand() Status Error - %r\n", Status));
    return Status;
  }
  DEBUG ((DEBUG_INFO, "Tpm2Unseal - Tpm2SubmitCommand() Succeeded\n"));

  if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
    DEBUG ((DEBUG_ERROR, "Tpm2Unseal - RecvBufferSize Error - %x\n", RecvBufferSize));
    return EFI_DEVICE_ERROR;
  }

  ResponseCode = SwapBytes32 (RecvBuffer.Header.responseCode);
  if (ResponseCode != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "Tpm2Unseal - responseCode - %x\n", ResponseCode));
    return EFI_DEVICE_ERROR;
  }
  DEBUG ((DEBUG_INFO, "Tpm2Unseal - TPM_RC_SUCCESS\n"));

  //
  // Return the response (OutData)
  //
  Buffer  = (UINT8 *)&RecvBuffer.OutData.size;
  u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (u16Size > MAX_SYM_DATA) {
    DEBUG ((DEBUG_ERROR, "Tpm2Unseal - u16Size error %x\n", u16Size));
    return EFI_DEVICE_ERROR;
  }
  OutData->size = u16Size;
  CopyMem (OutData->buffer, Buffer, u16Size);
  Buffer += u16Size;

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
TPM2B_PUBLIC_Mashal(
  IN TPM2B_PUBLIC *InPublic,
  OUT UINT8 *Buffer
  )
{
  UINT8          *PublicSizeBuffer;
  UINT16         InPublicSize;
  UINT16         PublicAreaType, SchemeAlg, SymAlgorithm, BufSize;
  UINT32         ObjectAttributes;

  PublicSizeBuffer = Buffer;
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->size));
  Buffer += sizeof (UINT16);

  InPublicSize = 0;
  PublicAreaType = InPublic->publicArea.type;
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (PublicAreaType));
  Buffer += sizeof (UINT16);
  InPublicSize += sizeof (UINT16);

  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.nameAlg));
  Buffer += sizeof (UINT16);
  InPublicSize += sizeof (UINT16);

  CopyMem (&ObjectAttributes, &InPublic->publicArea.objectAttributes, sizeof (ObjectAttributes));
  WriteUnaligned32 ((UINT32 *)Buffer, SwapBytes32 (ObjectAttributes));
  Buffer += sizeof (UINT32);
  InPublicSize += sizeof (UINT32);

  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.authPolicy.size));
  Buffer += sizeof (UINT16);
  InPublicSize += sizeof (UINT16);

  CopyMem (Buffer, InPublic->publicArea.authPolicy.buffer, InPublic->publicArea.authPolicy.size);
  Buffer += InPublic->publicArea.authPolicy.size;
  InPublicSize += InPublic->publicArea.authPolicy.size;

  // TPMU_PUBLIC_PARMS
  switch (PublicAreaType) {
    case TPM_ALG_KEYEDHASH:
      SchemeAlg = InPublic->publicArea.parameters.keyedHashDetail.scheme.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_HMAC:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.kdf));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    case TPM_ALG_SYMCIPHER:
      SymAlgorithm = InPublic->publicArea.parameters.symDetail.algorithm;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SymAlgorithm));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.keyBits.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.mode.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.keyBits.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.mode.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.symDetail.keyBits.xor_));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    case TPM_ALG_RSA:
      SymAlgorithm = InPublic->publicArea.parameters.rsaDetail.symmetric.algorithm;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SymAlgorithm));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.mode.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.symmetric.mode.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      SchemeAlg = InPublic->publicArea.parameters.rsaDetail.scheme.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_RSASSA:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.scheme.details.rsassa.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_RSAPSS:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.scheme.details.rsapss.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_OAEP:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.scheme.details.oaep.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_RSAES:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.rsaDetail.keyBits));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);

      WriteUnaligned32 ((UINT32 *)Buffer, SwapBytes32 (InPublic->publicArea.parameters.rsaDetail.exponent));
      Buffer += sizeof (UINT32);
      InPublicSize += sizeof (UINT32);
      break;

    case TPM_ALG_ECC:
      SymAlgorithm = InPublic->publicArea.parameters.eccDetail.symmetric.algorithm;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SymAlgorithm));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.keyBits.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.mode.aes));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.keyBits.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.symmetric.mode.SM4));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      SchemeAlg = InPublic->publicArea.parameters.eccDetail.scheme.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_ECDSA:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_ECDAA:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.count));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_ECSCHNORR:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.scheme.details.ecSchnorr.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_ECDH:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.curveID));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);

      SchemeAlg = InPublic->publicArea.parameters.eccDetail.kdf.scheme;
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (SchemeAlg));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);

      switch (SchemeAlg) {
        case TPM_ALG_MGF1:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.mgf1.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_108:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_sp800_108.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_56a:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_SP800_56a.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_KDF2:
          WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (InPublic->publicArea.parameters.eccDetail.kdf.details.kdf2.hashAlg));
          Buffer += sizeof (UINT16);
          InPublicSize += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    default:
      return EFI_UNSUPPORTED;
  }

  // PUBLIC_ID
  switch (PublicAreaType) {
    case TPM_ALG_KEYEDHASH:
      BufSize = InPublic->publicArea.unique.keyedHash.size;
      if (BufSize > sizeof (TPMU_HA)) {
        return EFI_INVALID_PARAMETER;
      }
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      CopyMem (Buffer, InPublic->publicArea.unique.keyedHash.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    case TPM_ALG_SYMCIPHER:
      BufSize = InPublic->publicArea.unique.sym.size;
      if (BufSize > sizeof (TPMU_HA)) {
        return EFI_INVALID_PARAMETER;
      }
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      CopyMem (Buffer, InPublic->publicArea.unique.sym.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    case TPM_ALG_RSA:
      BufSize = InPublic->publicArea.unique.rsa.size;
      if (BufSize > MAX_RSA_KEY_BYTES) {
        return EFI_INVALID_PARAMETER;
      }
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      CopyMem (Buffer, InPublic->publicArea.unique.rsa.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;

    case TPM_ALG_ECC:
      BufSize = InPublic->publicArea.unique.ecc.x.size;
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_INVALID_PARAMETER;
      }
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      CopyMem (Buffer, InPublic->publicArea.unique.ecc.x.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;

      BufSize = InPublic->publicArea.unique.ecc.y.size;
      if (BufSize > MAX_ECC_KEY_BYTES) {
        return EFI_INVALID_PARAMETER;
      }
      WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
      Buffer += sizeof (UINT16);
      InPublicSize += sizeof (UINT16);
      CopyMem (Buffer, InPublic->publicArea.unique.ecc.y.buffer, BufSize);
      Buffer += BufSize;
      InPublicSize += BufSize;
      break;
    default:
      return EFI_UNSUPPORTED;
  }
  //public size
  if (SwapBytes16 (ReadUnaligned16 ((UINT16 *)PublicSizeBuffer)) != InPublicSize) {
    WriteUnaligned16 ((UINT16 *)PublicSizeBuffer, SwapBytes16 (InPublicSize));
  }

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
TPM2B_PUBLIC_Unmashal(
  IN UINT8 *Buffer,
  IN UINT16 BufferSize,
  OUT TPM2B_PUBLIC *OutPublic
  )
{
  UINT16   OutPublicSize;
  UINT16   u16Buf, u16Size;
  UINT16   PublicAreaType, SchemeAlg, SymAlgorithm, BufSize, Algorithm;
  UINT32   ObjectAttributes;

  OutPublicSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  if (OutPublicSize > sizeof (TPMT_PUBLIC)) {
    DEBUG ((DEBUG_ERROR, "TPM2B_PUBLIC_Unmashal - OutPublicSize error %x\n", OutPublicSize));
    return EFI_UNSUPPORTED;
  }
  OutPublic->size = OutPublicSize;
  Buffer += sizeof (UINT16);

  PublicAreaType = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  OutPublic->publicArea.type = PublicAreaType;
  Buffer += sizeof (UINT16);

  OutPublic->publicArea.nameAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);

  ObjectAttributes = SwapBytes32 (ReadUnaligned32 ((UINT32 *)Buffer));
  CopyMem (&OutPublic->publicArea.objectAttributes, &ObjectAttributes, sizeof (ObjectAttributes));
  Buffer += sizeof (UINT32);

  BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  OutPublic->publicArea.authPolicy.size = BufSize;
  Buffer += sizeof (UINT16);
  if (BufSize > sizeof (TPMU_HA)) {
    DEBUG ((DEBUG_ERROR, "TPM2B_PUBLIC_Unmashal - authPolicy.size error %x\n", BufSize));
    return EFI_UNSUPPORTED;
  }
  CopyMem (OutPublic->publicArea.authPolicy.buffer, Buffer, BufSize);
  Buffer += BufSize;

  // TPMU_PUBLIC_PARMS
  switch (PublicAreaType) {
    case TPM_ALG_KEYEDHASH:
      SchemeAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.keyedHashDetail.scheme.scheme = SchemeAlg;
      Buffer += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_HMAC:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.keyedHashDetail.scheme.details.xor_.kdf = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    case TPM_ALG_SYMCIPHER:
      SymAlgorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.symDetail.algorithm = SymAlgorithm;
      Buffer += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.symDetail.keyBits.aes = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.symDetail.mode.aes = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.symDetail.keyBits.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.symDetail.mode.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_XOR:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.symDetail.keyBits.xor_ = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    case TPM_ALG_RSA:
      SymAlgorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.rsaDetail.symmetric.algorithm = SymAlgorithm;
      Buffer += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.aes = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.symmetric.mode.aes = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.symmetric.keyBits.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.symmetric.mode.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      SchemeAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.rsaDetail.scheme.scheme = SchemeAlg;
      Buffer += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_RSASSA:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.scheme.details.rsassa.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_RSAPSS:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.scheme.details.rsapss.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_OAEP:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.rsaDetail.scheme.details.oaep.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_RSAES:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      u16Buf = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.rsaDetail.keyBits = u16Buf;
      Buffer += sizeof (UINT16);
      OutPublic->publicArea.parameters.rsaDetail.exponent = SwapBytes32 (ReadUnaligned32 ((UINT32 *)Buffer));
      Buffer += sizeof (UINT32);
      break;

    case TPM_ALG_ECC:
      SymAlgorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.eccDetail.symmetric.algorithm = SymAlgorithm;
      Buffer += sizeof (UINT16);
      switch (SymAlgorithm) {
        case TPM_ALG_AES:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.symmetric.keyBits.aes = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.symmetric.mode.aes = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_SM4:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.symmetric.keyBits.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.symmetric.mode.SM4 = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      SchemeAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.eccDetail.scheme.scheme = SchemeAlg;
      Buffer += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_ECDSA:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_ECDAA:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          u16Buf = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecdaa.count = u16Buf;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_ECSCHNORR:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.scheme.details.ecSchnorr.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_ECDH:
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }

      u16Buf = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.eccDetail.curveID = u16Buf;
      Buffer += sizeof (UINT16);

      SchemeAlg = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.parameters.eccDetail.kdf.scheme = SchemeAlg;
      Buffer += sizeof (UINT16);
      switch (SchemeAlg) {
        case TPM_ALG_MGF1:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.kdf.details.mgf1.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_108:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_sp800_108.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_KDF1_SP800_56a:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.kdf.details.kdf1_SP800_56a.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_KDF2:
          Algorithm = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
          OutPublic->publicArea.parameters.eccDetail.kdf.details.kdf2.hashAlg = Algorithm;
          Buffer += sizeof (UINT16);
          break;
        case TPM_ALG_NULL:
          break;
        default:
          return EFI_UNSUPPORTED;
      }
      break;

    default:
      return EFI_UNSUPPORTED;
  }

  // TPMU_PUBLIC_ID
  switch (PublicAreaType) {
    case TPM_ALG_KEYEDHASH:
      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.keyedHash.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > sizeof (TPMU_HA)) {
        DEBUG ((DEBUG_ERROR, "TPM2B_PUBLIC_Unmashal - keyedHash.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.keyedHash.buffer, Buffer, u16Size);
      Buffer += u16Size;
      break;

    case TPM_ALG_SYMCIPHER:
      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.sym.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > sizeof (TPMU_HA)) {
        DEBUG ((DEBUG_ERROR, "TPM2B_PUBLIC_Unmashal - sym.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.sym.buffer, Buffer, u16Size);
      Buffer += u16Size;
      break;

    case TPM_ALG_RSA:
      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.rsa.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > MAX_RSA_KEY_BYTES) {
        DEBUG ((DEBUG_ERROR, "TPM2B_PUBLIC_Unmashal - rsa.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.rsa.buffer, Buffer, u16Size);
      Buffer += u16Size;
      break;

    case TPM_ALG_ECC:
      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.ecc.x.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > MAX_ECC_KEY_BYTES) {
        DEBUG ((DEBUG_ERROR, "TPM2B_PUBLIC_Unmashal - ecc.x.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.ecc.x.buffer, Buffer, u16Size);
      Buffer += u16Size;

      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.ecc.y.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > MAX_ECC_KEY_BYTES) {
        DEBUG ((DEBUG_ERROR, "TPM2B_PUBLIC_Unmashal - ecc.y.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.ecc.y.buffer, Buffer, u16Size);
      Buffer += u16Size;
      break;

    default:
      return EFI_UNSUPPORTED;
  }

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
TPM2B_PRIVATE_Mashal(
  IN TPM2B_PRIVATE *PrivateInfo,
  OUT UINT8 *Buffer
  )
{
  UINT16 BufSize;

  BufSize = PrivateInfo->size;
  if (BufSize > sizeof (PrivateInfo->buffer)) {
    return EFI_UNSUPPORTED;
  }

  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (BufSize));
  Buffer += sizeof (UINT16);

  CopyMem (Buffer, PrivateInfo->buffer, BufSize);
  Buffer += BufSize;

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
TPM2B_PRIVATE_Unmashal(
  IN UINT8 *Buffer,
  IN UINT16 BufferSize,
  OUT TPM2B_PRIVATE *PrivateInfo
  )
{
  UINT16 BufSize;

  BufSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  if (BufSize > sizeof (PrivateInfo->buffer)) {
    return EFI_UNSUPPORTED;
  }
  PrivateInfo->size = BufSize;
  Buffer += sizeof (UINT16);

  CopyMem (PrivateInfo->buffer, Buffer, BufSize);
  Buffer += BufSize;

  return EFI_SUCCESS;
}
