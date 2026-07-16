/** @file
  Implement TPM2 Hierarchy related command.

Copyright (c) 2013 - 2018, Intel Corporation. All rights reserved. <BR>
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
  TPM2_COMMAND_HEADER       Header;
  TPMI_RH_HIERARCHY_AUTH    AuthHandle;
  UINT32                    AuthSessionSize;
  TPMS_AUTH_COMMAND         AuthSession;
  TPM2B_DIGEST              AuthPolicy;
  TPMI_ALG_HASH             HashAlg;
} TPM2_SET_PRIMARY_POLICY_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  AuthSessionSize;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_SET_PRIMARY_POLICY_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER    Header;
  TPMI_RH_CLEAR          AuthHandle;
  UINT32                 AuthorizationSize;
  TPMS_AUTH_COMMAND      AuthSession;
} TPM2_CLEAR_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  ParameterSize;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_CLEAR_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER    Header;
  TPMI_RH_CLEAR          AuthHandle;
  UINT32                 AuthorizationSize;
  TPMS_AUTH_COMMAND      AuthSession;
  TPMI_YES_NO            Disable;
} TPM2_CLEAR_CONTROL_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  ParameterSize;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_CLEAR_CONTROL_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER       Header;
  TPMI_RH_HIERARCHY_AUTH    AuthHandle;
  UINT32                    AuthorizationSize;
  TPMS_AUTH_COMMAND         AuthSession;
  TPM2B_AUTH                NewAuth;
} TPM2_HIERARCHY_CHANGE_AUTH_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  ParameterSize;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_HIERARCHY_CHANGE_AUTH_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER    Header;
  TPMI_RH_PLATFORM       AuthHandle;
  UINT32                 AuthorizationSize;
  TPMS_AUTH_COMMAND      AuthSession;
} TPM2_CHANGE_EPS_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  ParameterSize;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_CHANGE_EPS_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER    Header;
  TPMI_RH_PLATFORM       AuthHandle;
  UINT32                 AuthorizationSize;
  TPMS_AUTH_COMMAND      AuthSession;
} TPM2_CHANGE_PPS_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  ParameterSize;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_CHANGE_PPS_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER    Header;
  TPMI_RH_HIERARCHY      AuthHandle;
  UINT32                 AuthorizationSize;
  TPMS_AUTH_COMMAND      AuthSession;
  TPMI_RH_HIERARCHY      Hierarchy;
  TPMI_YES_NO            State;
} TPM2_HIERARCHY_CONTROL_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  UINT32                  ParameterSize;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_HIERARCHY_CONTROL_RESPONSE;

typedef struct {
  TPM2_COMMAND_HEADER       Header;
  TPMI_RH_HIERARCHY_AUTH    AuthHandle;
  UINT32                    AuthSessionSize;
  TPMS_AUTH_COMMAND         AuthSession;
  TPM2B_SENSITIVE_CREATE    InSensitive;
  TPM2B_PUBLIC              InPublic;
  TPM2B_DATA                OutsideInfo;
  TPML_PCR_SELECTION        CreationPCR;
} TPM2_CREATE_PRIMARY_COMMAND;

typedef struct {
  TPM2_RESPONSE_HEADER    Header;
  TPM_HANDLE              ObjectHandle;
  UINT32                  AuthSessionSize;
  TPM2B_PUBLIC            OutPublic;
  TPM2B_CREATION_DATA     CreationData;
  TPM2B_DIGEST            CreationHash;
  TPMT_TK_CREATION        CreationTicket ;
  TPM2B_NAME              Name;
  TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_CREATE_PRIMARY_RESPONSE;

#pragma pack()

/**
  This command allows setting of the authorization policy for the platform hierarchy (platformPolicy), the
  storage hierarchy (ownerPolicy), and and the endorsement hierarchy (endorsementPolicy).

  @param[in]  AuthHandle            TPM_RH_ENDORSEMENT, TPM_RH_OWNER or TPM_RH_PLATFORM+{PP} parameters to be validated
  @param[in]  AuthSession           Auth Session context
  @param[in]  AuthPolicy            An authorization policy hash
  @param[in]  HashAlg               The hash algorithm to use for the policy

  @retval EFI_SUCCESS      Operation completed successfully.
  @retval EFI_DEVICE_ERROR Unexpected device behavior.
**/
EFI_STATUS
EFIAPI
Tpm2SetPrimaryPolicy (
  IN  TPMI_RH_HIERARCHY_AUTH  AuthHandle,
  IN  TPMS_AUTH_COMMAND       *AuthSession,
  IN  TPM2B_DIGEST            *AuthPolicy,
  IN  TPMI_ALG_HASH           HashAlg
  )
{
  EFI_STATUS                        Status;
  TPM2_SET_PRIMARY_POLICY_COMMAND   SendBuffer;
  TPM2_SET_PRIMARY_POLICY_RESPONSE  RecvBuffer;
  UINT32                            SendBufferSize;
  UINT32                            RecvBufferSize;
  UINT8                             *Buffer;
  UINT32                            SessionInfoSize;

  //
  // Construct command
  //
  SendBuffer.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  SendBuffer.Header.commandCode = SwapBytes32 (TPM_CC_SetPrimaryPolicy);

  SendBuffer.AuthHandle = SwapBytes32 (AuthHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&SendBuffer.AuthSession;

  // sessionInfoSize
  SessionInfoSize            = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer                    += SessionInfoSize;
  SendBuffer.AuthSessionSize = SwapBytes32 (SessionInfoSize);

  //
  // Real data
  //
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (AuthPolicy->size));
  Buffer += sizeof (UINT16);
  CopyMem (Buffer, AuthPolicy->buffer, AuthPolicy->size);
  Buffer += AuthPolicy->size;
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (HashAlg));
  Buffer += sizeof (UINT16);

  SendBufferSize              = (UINT32)((UINTN)Buffer - (UINTN)&SendBuffer);
  SendBuffer.Header.paramSize = SwapBytes32 (SendBufferSize);

  //
  // send Tpm command
  //
  RecvBufferSize = sizeof (RecvBuffer);
  Status         = Tpm2SubmitCommand (SendBufferSize, (UINT8 *)&SendBuffer, &RecvBufferSize, (UINT8 *)&RecvBuffer);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
    DEBUG ((DEBUG_ERROR, "Tpm2SetPrimaryPolicy - RecvBufferSize Error - %x\n", RecvBufferSize));
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

  if (SwapBytes32 (RecvBuffer.Header.responseCode) != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "Tpm2SetPrimaryPolicy - responseCode - %x\n", SwapBytes32 (RecvBuffer.Header.responseCode)));
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

Done:
  //
  // Clear AuthSession Content
  //
  ZeroMem (&SendBuffer, sizeof (SendBuffer));
  ZeroMem (&RecvBuffer, sizeof (RecvBuffer));
  return Status;
}

/**
  This command removes all TPM context associated with a specific Owner.

  @param[in] AuthHandle        TPM_RH_LOCKOUT or TPM_RH_PLATFORM+{PP}
  @param[in] AuthSession       Auth Session context

  @retval EFI_SUCCESS      Operation completed successfully.
  @retval EFI_DEVICE_ERROR Unexpected device behavior.
**/
EFI_STATUS
EFIAPI
Tpm2Clear (
  IN TPMI_RH_CLEAR      AuthHandle,
  IN TPMS_AUTH_COMMAND  *AuthSession OPTIONAL
  )
{
  EFI_STATUS           Status;
  TPM2_CLEAR_COMMAND   Cmd;
  TPM2_CLEAR_RESPONSE  Res;
  UINT32               ResultBufSize;
  UINT32               CmdSize;
  UINT32               RespSize;
  UINT8                *Buffer;
  UINT32               SessionInfoSize;

  Cmd.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  Cmd.Header.commandCode = SwapBytes32 (TPM_CC_Clear);
  Cmd.AuthHandle         = SwapBytes32 (AuthHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&Cmd.AuthSession;

  // sessionInfoSize
  SessionInfoSize       = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer               += SessionInfoSize;
  Cmd.AuthorizationSize = SwapBytes32 (SessionInfoSize);

  CmdSize              = (UINT32)(Buffer - (UINT8 *)&Cmd);
  Cmd.Header.paramSize = SwapBytes32 (CmdSize);

  ResultBufSize = sizeof (Res);
  Status        = Tpm2SubmitCommand (CmdSize, (UINT8 *)&Cmd, &ResultBufSize, (UINT8 *)&Res);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (ResultBufSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "Clear: Failed ExecuteCommand: Buffer Too Small\r\n"));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Validate response headers
  //
  RespSize = SwapBytes32 (Res.Header.paramSize);
  if (RespSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "Clear: Response size too large! %d\r\n", RespSize));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Fail if command failed
  //
  if (SwapBytes32 (Res.Header.responseCode) != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "Clear: Response Code error! 0x%08x\r\n", SwapBytes32 (Res.Header.responseCode)));
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

  //
  // Unmarshal the response
  //

  // None
Done:
  //
  // Clear AuthSession Content
  //
  ZeroMem (&Cmd, sizeof (Cmd));
  ZeroMem (&Res, sizeof (Res));
  return Status;
}

/**
  Disables and enables the execution of TPM2_Clear().

  @param[in] AuthHandle        TPM_RH_LOCKOUT or TPM_RH_PLATFORM+{PP}
  @param[in] AuthSession       Auth Session context
  @param[in] Disable           YES if the disableOwnerClear flag is to be SET,
                               NO if the flag is to be CLEAR.

  @retval EFI_SUCCESS      Operation completed successfully.
  @retval EFI_DEVICE_ERROR Unexpected device behavior.
**/
EFI_STATUS
EFIAPI
Tpm2ClearControl (
  IN TPMI_RH_CLEAR      AuthHandle,
  IN TPMS_AUTH_COMMAND  *AuthSession  OPTIONAL,
  IN TPMI_YES_NO        Disable
  )
{
  EFI_STATUS                   Status;
  TPM2_CLEAR_CONTROL_COMMAND   Cmd;
  TPM2_CLEAR_CONTROL_RESPONSE  Res;
  UINT32                       ResultBufSize;
  UINT32                       CmdSize;
  UINT32                       RespSize;
  UINT8                        *Buffer;
  UINT32                       SessionInfoSize;

  Cmd.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  Cmd.Header.commandCode = SwapBytes32 (TPM_CC_ClearControl);
  Cmd.AuthHandle         = SwapBytes32 (AuthHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&Cmd.AuthSession;

  // sessionInfoSize
  SessionInfoSize       = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer               += SessionInfoSize;
  Cmd.AuthorizationSize = SwapBytes32 (SessionInfoSize);

  // disable
  *(UINT8 *)Buffer = Disable;
  Buffer++;

  CmdSize              = (UINT32)(Buffer - (UINT8 *)&Cmd);
  Cmd.Header.paramSize = SwapBytes32 (CmdSize);

  ResultBufSize = sizeof (Res);
  Status        = Tpm2SubmitCommand (CmdSize, (UINT8 *)&Cmd, &ResultBufSize, (UINT8 *)&Res);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (ResultBufSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "ClearControl: Failed ExecuteCommand: Buffer Too Small\r\n"));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Validate response headers
  //
  RespSize = SwapBytes32 (Res.Header.paramSize);
  if (RespSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "ClearControl: Response size too large! %d\r\n", RespSize));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Fail if command failed
  //
  if (SwapBytes32 (Res.Header.responseCode) != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "ClearControl: Response Code error! 0x%08x\r\n", SwapBytes32 (Res.Header.responseCode)));
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

  //
  // Unmarshal the response
  //

  // None
Done:
  //
  // Clear AuthSession Content
  //
  ZeroMem (&Cmd, sizeof (Cmd));
  ZeroMem (&Res, sizeof (Res));
  return Status;
}

/**
  This command allows the authorization secret for a hierarchy or lockout to be changed using the current
  authorization value as the command authorization.

  @param[in] AuthHandle        TPM_RH_LOCKOUT, TPM_RH_ENDORSEMENT, TPM_RH_OWNER or TPM_RH_PLATFORM+{PP}
  @param[in] AuthSession       Auth Session context
  @param[in] NewAuth           New authorization secret

  @retval EFI_SUCCESS      Operation completed successfully.
  @retval EFI_DEVICE_ERROR Unexpected device behavior.
**/
EFI_STATUS
EFIAPI
Tpm2HierarchyChangeAuth (
  IN TPMI_RH_HIERARCHY_AUTH  AuthHandle,
  IN TPMS_AUTH_COMMAND       *AuthSession,
  IN TPM2B_AUTH              *NewAuth
  )
{
  EFI_STATUS                           Status;
  TPM2_HIERARCHY_CHANGE_AUTH_COMMAND   Cmd;
  TPM2_HIERARCHY_CHANGE_AUTH_RESPONSE  Res;
  UINT32                               CmdSize;
  UINT32                               RespSize;
  UINT8                                *Buffer;
  UINT32                               SessionInfoSize;
  UINT8                                *ResultBuf;
  UINT32                               ResultBufSize;

  //
  // Construct command
  //
  Cmd.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  Cmd.Header.paramSize   = SwapBytes32 (sizeof (Cmd));
  Cmd.Header.commandCode = SwapBytes32 (TPM_CC_HierarchyChangeAuth);
  Cmd.AuthHandle         = SwapBytes32 (AuthHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&Cmd.AuthSession;

  // sessionInfoSize
  SessionInfoSize       = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer               += SessionInfoSize;
  Cmd.AuthorizationSize = SwapBytes32 (SessionInfoSize);

  // New Authorization size
  WriteUnaligned16 ((UINT16 *)Buffer, SwapBytes16 (NewAuth->size));
  Buffer += sizeof (UINT16);

  // New Authorization
  CopyMem (Buffer, NewAuth->buffer, NewAuth->size);
  Buffer += NewAuth->size;

  CmdSize              = (UINT32)(Buffer - (UINT8 *)&Cmd);
  Cmd.Header.paramSize = SwapBytes32 (CmdSize);

  ResultBuf     = (UINT8 *)&Res;
  ResultBufSize = sizeof (Res);

  //
  // Call the TPM
  //
  Status = Tpm2SubmitCommand (
             CmdSize,
             (UINT8 *)&Cmd,
             &ResultBufSize,
             ResultBuf
             );
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (ResultBufSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "HierarchyChangeAuth: Failed ExecuteCommand: Buffer Too Small\r\n"));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Validate response headers
  //
  RespSize = SwapBytes32 (Res.Header.paramSize);
  if (RespSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "HierarchyChangeAuth: Response size too large! %d\r\n", RespSize));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Fail if command failed
  //
  if (SwapBytes32 (Res.Header.responseCode) != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "HierarchyChangeAuth: Response Code error! 0x%08x\r\n", SwapBytes32 (Res.Header.responseCode)));
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

Done:
  //
  // Clear AuthSession Content
  //
  ZeroMem (&Cmd, sizeof (Cmd));
  ZeroMem (&Res, sizeof (Res));
  return Status;
}

/**
  This replaces the current EPS with a value from the RNG and sets the Endorsement hierarchy controls to
  their default initialization values.

  @param[in] AuthHandle        TPM_RH_PLATFORM+{PP}
  @param[in] AuthSession       Auth Session context

  @retval EFI_SUCCESS      Operation completed successfully.
  @retval EFI_DEVICE_ERROR Unexpected device behavior.
**/
EFI_STATUS
EFIAPI
Tpm2ChangeEPS (
  IN TPMI_RH_PLATFORM   AuthHandle,
  IN TPMS_AUTH_COMMAND  *AuthSession
  )
{
  EFI_STATUS                Status;
  TPM2_CHANGE_EPS_COMMAND   Cmd;
  TPM2_CHANGE_EPS_RESPONSE  Res;
  UINT32                    CmdSize;
  UINT32                    RespSize;
  UINT8                     *Buffer;
  UINT32                    SessionInfoSize;
  UINT8                     *ResultBuf;
  UINT32                    ResultBufSize;

  //
  // Construct command
  //
  Cmd.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  Cmd.Header.paramSize   = SwapBytes32 (sizeof (Cmd));
  Cmd.Header.commandCode = SwapBytes32 (TPM_CC_ChangeEPS);
  Cmd.AuthHandle         = SwapBytes32 (AuthHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&Cmd.AuthSession;

  // sessionInfoSize
  SessionInfoSize       = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer               += SessionInfoSize;
  Cmd.AuthorizationSize = SwapBytes32 (SessionInfoSize);

  CmdSize              = (UINT32)(Buffer - (UINT8 *)&Cmd);
  Cmd.Header.paramSize = SwapBytes32 (CmdSize);

  ResultBuf     = (UINT8 *)&Res;
  ResultBufSize = sizeof (Res);

  //
  // Call the TPM
  //
  Status = Tpm2SubmitCommand (
             CmdSize,
             (UINT8 *)&Cmd,
             &ResultBufSize,
             ResultBuf
             );
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (ResultBufSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "ChangeEPS: Failed ExecuteCommand: Buffer Too Small\r\n"));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Validate response headers
  //
  RespSize = SwapBytes32 (Res.Header.paramSize);
  if (RespSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "ChangeEPS: Response size too large! %d\r\n", RespSize));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Fail if command failed
  //
  if (SwapBytes32 (Res.Header.responseCode) != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "ChangeEPS: Response Code error! 0x%08x\r\n", SwapBytes32 (Res.Header.responseCode)));
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

Done:
  //
  // Clear AuthSession Content
  //
  ZeroMem (&Cmd, sizeof (Cmd));
  ZeroMem (&Res, sizeof (Res));
  return Status;
}

/**
  This replaces the current PPS with a value from the RNG and sets platformPolicy to the default
  initialization value (the Empty Buffer).

  @param[in] AuthHandle        TPM_RH_PLATFORM+{PP}
  @param[in] AuthSession       Auth Session context

  @retval EFI_SUCCESS      Operation completed successfully.
  @retval EFI_DEVICE_ERROR Unexpected device behavior.
**/
EFI_STATUS
EFIAPI
Tpm2ChangePPS (
  IN TPMI_RH_PLATFORM   AuthHandle,
  IN TPMS_AUTH_COMMAND  *AuthSession
  )
{
  EFI_STATUS                Status;
  TPM2_CHANGE_PPS_COMMAND   Cmd;
  TPM2_CHANGE_PPS_RESPONSE  Res;
  UINT32                    CmdSize;
  UINT32                    RespSize;
  UINT8                     *Buffer;
  UINT32                    SessionInfoSize;
  UINT8                     *ResultBuf;
  UINT32                    ResultBufSize;

  //
  // Construct command
  //
  Cmd.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  Cmd.Header.paramSize   = SwapBytes32 (sizeof (Cmd));
  Cmd.Header.commandCode = SwapBytes32 (TPM_CC_ChangePPS);
  Cmd.AuthHandle         = SwapBytes32 (AuthHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&Cmd.AuthSession;

  // sessionInfoSize
  SessionInfoSize       = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer               += SessionInfoSize;
  Cmd.AuthorizationSize = SwapBytes32 (SessionInfoSize);

  CmdSize              = (UINT32)(Buffer - (UINT8 *)&Cmd);
  Cmd.Header.paramSize = SwapBytes32 (CmdSize);

  ResultBuf     = (UINT8 *)&Res;
  ResultBufSize = sizeof (Res);

  //
  // Call the TPM
  //
  Status = Tpm2SubmitCommand (
             CmdSize,
             (UINT8 *)&Cmd,
             &ResultBufSize,
             ResultBuf
             );
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (ResultBufSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "ChangePPS: Failed ExecuteCommand: Buffer Too Small\r\n"));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Validate response headers
  //
  RespSize = SwapBytes32 (Res.Header.paramSize);
  if (RespSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "ChangePPS: Response size too large! %d\r\n", RespSize));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Fail if command failed
  //
  if (SwapBytes32 (Res.Header.responseCode) != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "ChangePPS: Response Code error! 0x%08x\r\n", SwapBytes32 (Res.Header.responseCode)));
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

Done:
  //
  // Clear AuthSession Content
  //
  ZeroMem (&Cmd, sizeof (Cmd));
  ZeroMem (&Res, sizeof (Res));
  return Status;
}

/**
  This command enables and disables use of a hierarchy.

  @param[in] AuthHandle        TPM_RH_ENDORSEMENT, TPM_RH_OWNER or TPM_RH_PLATFORM+{PP}
  @param[in] AuthSession       Auth Session context
  @param[in] Hierarchy         Hierarchy of the enable being modified
  @param[in] State             YES if the enable should be SET,
                               NO if the enable should be CLEAR

  @retval EFI_SUCCESS      Operation completed successfully.
  @retval EFI_DEVICE_ERROR Unexpected device behavior.
**/
EFI_STATUS
EFIAPI
Tpm2HierarchyControl (
  IN TPMI_RH_HIERARCHY  AuthHandle,
  IN TPMS_AUTH_COMMAND  *AuthSession,
  IN TPMI_RH_HIERARCHY  Hierarchy,
  IN TPMI_YES_NO        State
  )
{
  EFI_STATUS                       Status;
  TPM2_HIERARCHY_CONTROL_COMMAND   Cmd;
  TPM2_HIERARCHY_CONTROL_RESPONSE  Res;
  UINT32                           CmdSize;
  UINT32                           RespSize;
  UINT8                            *Buffer;
  UINT32                           SessionInfoSize;
  UINT8                            *ResultBuf;
  UINT32                           ResultBufSize;

  //
  // Construct command
  //
  Cmd.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  Cmd.Header.paramSize   = SwapBytes32 (sizeof (Cmd));
  Cmd.Header.commandCode = SwapBytes32 (TPM_CC_HierarchyControl);
  Cmd.AuthHandle         = SwapBytes32 (AuthHandle);

  //
  // Add in Auth session
  //
  Buffer = (UINT8 *)&Cmd.AuthSession;

  // sessionInfoSize
  SessionInfoSize       = CopyAuthSessionCommand (AuthSession, Buffer);
  Buffer               += SessionInfoSize;
  Cmd.AuthorizationSize = SwapBytes32 (SessionInfoSize);

  WriteUnaligned32 ((UINT32 *)Buffer, SwapBytes32 (Hierarchy));
  Buffer += sizeof (UINT32);

  *(UINT8 *)Buffer = State;
  Buffer++;

  CmdSize              = (UINT32)(Buffer - (UINT8 *)&Cmd);
  Cmd.Header.paramSize = SwapBytes32 (CmdSize);

  ResultBuf     = (UINT8 *)&Res;
  ResultBufSize = sizeof (Res);

  //
  // Call the TPM
  //
  Status = Tpm2SubmitCommand (
             CmdSize,
             (UINT8 *)&Cmd,
             &ResultBufSize,
             ResultBuf
             );
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (ResultBufSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "HierarchyControl: Failed ExecuteCommand: Buffer Too Small\r\n"));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Validate response headers
  //
  RespSize = SwapBytes32 (Res.Header.paramSize);
  if (RespSize > sizeof (Res)) {
    DEBUG ((DEBUG_ERROR, "HierarchyControl: Response size too large! %d\r\n", RespSize));
    Status = EFI_BUFFER_TOO_SMALL;
    goto Done;
  }

  //
  // Fail if command failed
  //
  if (SwapBytes32 (Res.Header.responseCode) != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "HierarchyControl: Response Code error! 0x%08x\r\n", SwapBytes32 (Res.Header.responseCode)));
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

Done:
  //
  // Clear AuthSession Content
  //
  ZeroMem (&Cmd, sizeof (Cmd));
  ZeroMem (&Res, sizeof (Res));
  return Status;
}

/**
  This command creates a primary object.

  @param[in] AuthHandle        TPM_RH_ENDORSEMENT, TPM_RH_OWNER, TPM_RH_PLATFORM+{PP}, or TPM_RH_NULL, or the associated firmware-limited or SVN-limited hierarchies
  @param[in] AuthSession       Auth Session context
  @param[in] inSensitive       The sensitive data
  @param[in] inPublic          The public template
  @param[in] outsideInfo       Data that will be included in the creation data
  @param[in] creationPCR       PCR that will be used in creation data
  @param[out] ObjectHandle     Handle of type TPM_HT_TRANSIENT for created primary object
  @param[out] OutPublic        The public portion of the created object
  @param[out] CreationData     Contains a TPMS_CREATION_DATA
  @param[out] CreationHash     Digest of creationData.creationData using nameAlg of outPublic
  @param[out] CreationTicket   Ticket used by TPM2_CertifyCreation() to validate that the creation data was produced by the TPM
  @param[out] Name             The name of the created object
  @retval EFI_SUCCESS          Operation completed successfully.
  @retval EFI_DEVICE_ERROR     Unexpected device behavior.
  @retval EFI_UNSUPPORTED      Unsupported parameter.
**/
EFI_STATUS
EFIAPI
Tpm2CreatePrimary(
  IN TPMI_RH_HIERARCHY       AuthHandle,
  IN TPMS_AUTH_COMMAND       *AuthSession,
  IN TPM2B_SENSITIVE_CREATE  *InSensitive,
  IN TPM2B_PUBLIC            *InPublic,
  IN TPM2B_DATA              *OutsideInfo,
  IN TPML_PCR_SELECTION      *CreationPCR,
  OUT TPM_HANDLE             *ObjectHandle,
  OUT TPM2B_PUBLIC           *OutPublic,
  OUT TPM2B_CREATION_DATA    *CreationData,
  OUT TPM2B_DIGEST           *CreationHash,
  OUT TPMT_TK_CREATION       *CreationTicket,
  OUT TPM2B_NAME             *Name
  )
{
  EFI_STATUS                    Status;
  TPM2_CREATE_PRIMARY_COMMAND   SendBuffer;
  TPM2_CREATE_PRIMARY_RESPONSE  RecvBuffer;
  UINT32                        SendBufferSize;
  UINT32                        RecvBufferSize;
  UINT8                         *Buffer;
  UINT8                         *PublicSizeBuffer;
  UINT32                        SessionInfoSize;
  TPM_RC                        ResponseCode;
  UINTN                         Index;
  UINT16                        InPublicSize;
  UINT16                        OutPublicSize;
  UINT16                        CreationDataSize;
  UINT16                        CreationHashSize;
  UINT16                        NameSize;
  UINT16                        CreationTktDgstSize;
  UINT16                        u16Buf, u16Size;
  UINT16                        PublicAreaType, SchemeAlg, SymAlgorithm, BufSize, Algorithm;
  UINT32                        Count, ObjectAttributes;
  UINT32                        RespPcrSelCount;

  //
  // Construct command
  //
  SendBuffer.Header.tag         = SwapBytes16 (TPM_ST_SESSIONS);
  SendBuffer.Header.commandCode = SwapBytes32 (TPM_CC_CreatePrimary);
  SendBuffer.AuthHandle         = SwapBytes32 (AuthHandle);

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

  // PublicAreaType stays in host order; swap only on write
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
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - Tpm2SubmitCommand() Status Error - %r\n", Status));
    return Status;
  }
  DEBUG ((DEBUG_INFO, "Tpm2CreatePrimary - Tpm2SubmitCommand() Succeeded\n"));

  if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - RecvBufferSize Error - %x\n", RecvBufferSize));
    return EFI_DEVICE_ERROR;
  }

  ResponseCode = SwapBytes32 (RecvBuffer.Header.responseCode);
  if (ResponseCode != TPM_RC_SUCCESS) {
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - responseCode - %x\n", ResponseCode));
    return EFI_DEVICE_ERROR;
  }
  DEBUG ((DEBUG_INFO, "Tpm2CreatePrimary - TPM_RC_SUCCESS\n"));

  //
  // Basic check (walk the response to validate every size field)
  //
  Buffer        = (UINT8 *)&RecvBuffer.OutPublic.size;
  OutPublicSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer       += sizeof (UINT16);
  if (OutPublicSize > sizeof (TPMT_PUBLIC)) {
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - OutPublicSize error %x\n", OutPublicSize));
    return EFI_DEVICE_ERROR;
  }
  Buffer += OutPublicSize;

  CreationDataSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (CreationDataSize > sizeof (TPMS_CREATION_DATA)) {
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - CreationDataSize error %x\n", CreationDataSize));
    return EFI_DEVICE_ERROR;
  }
  Buffer += CreationDataSize;

  CreationHashSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (CreationHashSize > sizeof (TPMU_HA)) {
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - CreationHashSize error %x\n", CreationHashSize));
    return EFI_DEVICE_ERROR;
  }

  // CreationHashSize + TPM_ST(2) + TPMI_RH_HIERARCHY(4)
  Buffer += CreationHashSize + sizeof (UINT16) + sizeof (UINT32);

  CreationTktDgstSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (CreationTktDgstSize > sizeof (TPMU_HA)) {
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - CreationTktDgstSize error %x\n", CreationTktDgstSize));
    return EFI_DEVICE_ERROR;
  }
  Buffer += CreationTktDgstSize;

  NameSize = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Buffer += sizeof (UINT16);
  if (NameSize > sizeof (TPMU_NAME)) {
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - NameSize error %x\n", NameSize));
    return EFI_DEVICE_ERROR;
  }

  //
  // Return the response
  //

  // ObjectHandle
  Buffer        = (UINT8 *)&RecvBuffer.ObjectHandle;
  *ObjectHandle = SwapBytes32 (ReadUnaligned32 ((UINT32 *)Buffer));

  // OutPublic (parse field-by-field from the wire)
  Buffer          = (UINT8 *)&RecvBuffer.OutPublic.size;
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
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - authPolicy.size error %x\n", BufSize));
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
        DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - keyedHash.size error %x\n", u16Size));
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
        DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - sym.size error %x\n", u16Size));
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
        DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - rsa.size error %x\n", u16Size));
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
        DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - ecc.x.size error %x\n", u16Size));
        return EFI_DEVICE_ERROR;
      }
      CopyMem (OutPublic->publicArea.unique.ecc.x.buffer, Buffer, u16Size);
      Buffer += u16Size;

      u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
      OutPublic->publicArea.unique.ecc.y.size = u16Size;
      Buffer += sizeof (UINT16);
      if (u16Size > MAX_ECC_KEY_BYTES) {
        DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - ecc.y.size error %x\n", u16Size));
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
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - pcrSelect.count error %x\n", RespPcrSelCount));
    return EFI_DEVICE_ERROR;
  }

  for (Index = 0; Index < RespPcrSelCount; Index++) {
    CreationData->creationData.pcrSelect.pcrSelections[Index].hash =
      SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
    Buffer += sizeof (UINT16);

    CreationData->creationData.pcrSelect.pcrSelections[Index].sizeofSelect = *Buffer;
    Buffer++;

    if (CreationData->creationData.pcrSelect.pcrSelections[Index].sizeofSelect > PCR_SELECT_MAX) {
      DEBUG ((
        DEBUG_ERROR,
        "Tpm2CreatePrimary - pcrSelections[%d].sizeofSelect error %x\n",
        Index,
        CreationData->creationData.pcrSelect.pcrSelections[Index].sizeofSelect
        ));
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
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - pcrDigest.size %x error\n", u16Size));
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
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - parentName.size %x error\n", u16Size));
    return EFI_DEVICE_ERROR;
  }
  CopyMem (CreationData->creationData.parentName.name, Buffer, u16Size);
  Buffer += u16Size;

  // creationData.parentQualifiedName
  u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  CreationData->creationData.parentQualifiedName.size = u16Size;
  Buffer += sizeof (UINT16);
  if (u16Size > sizeof (TPMU_NAME)) {
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - parentQualifiedName.size %x error\n", u16Size));
    return EFI_DEVICE_ERROR;
  }
  CopyMem (CreationData->creationData.parentQualifiedName.name, Buffer, u16Size);
  Buffer += u16Size;

  // creationData.outsideInfo
  u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  CreationData->creationData.outsideInfo.size = u16Size;
  Buffer += sizeof (UINT16);
  if (u16Size > sizeof (TPMT_HA)) {
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - outsideInfo.size %x error\n", u16Size));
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
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - CreationHash->size %x error\n", u16Size));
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
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - CreationTicket->digest.size %x error\n", u16Size));
    return EFI_DEVICE_ERROR;
  }
  CopyMem (CreationTicket->digest.buffer, Buffer, u16Size);
  Buffer += u16Size;

  //
  // Name
  //
  u16Size = SwapBytes16 (ReadUnaligned16 ((UINT16 *)Buffer));
  Name->size = u16Size;
  Buffer += sizeof (UINT16);
  if (u16Size > sizeof (TPMU_NAME)) {
    DEBUG ((DEBUG_ERROR, "Tpm2CreatePrimary - Name->size %x error\n", u16Size));
    return EFI_DEVICE_ERROR;
  }
  CopyMem (Name->name, Buffer, u16Size);
  Buffer += u16Size;

  return EFI_SUCCESS;
}
