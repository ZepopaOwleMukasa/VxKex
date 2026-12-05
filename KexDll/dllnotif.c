///////////////////////////////////////////////////////////////////////////////
//
// Module Name:
//
//     dllnotif.c
//
// Abstract:
//
//     Contains a routine which is called after a DLL is mapped into the
//     process, but before its imports are resolved. This is the opportune
//     moment to rewrite DLL imports.
//
// Author:
//
//     vxiiduu (18-Oct-2022)
//
// Revision History:
//
//     vxiiduu              18-Oct-2022  Initial creation.
//     vxiiduu              23-Feb-2024  Change wording from "loaded" to "mapped"
//                                       in order to better reflect reality.
//     vxiiduu              19-May-2026  Move ASH stuff to ashdetec.c
//
///////////////////////////////////////////////////////////////////////////////

#include "buildcfg.h"
#include "kexdllp.h"

//
// This function is called within a try/except block inside NTDLL. So if we
// fuck up here, nothing super bad is going to happen, although of course it
// should still be avoided.
//
// NotificationData->Flags contains values starting with LDR_DLL_LOADED_FLAG_
// and it can (in Windows XP) only be 0 or 1. A value of 1 means that the DLL
// has been relocated. In Windows 7, NotificationData->Flags is always zero 
// and there is no information that can be gathered through this flag.
//
// This function is not called to notify for DLL unloads if the process is
// exiting. This is because, as an optimization, the LdrUnloadDll (XP) or 
// LdrpUnloadDll (Win7) routine does not actually unmap any DLLs when the
// process is exiting.
//
VOID NTAPI KexDllNotificationCallback(
    IN  LDR_DLL_NOTIFICATION_REASON Reason,
    IN  PCLDR_DLL_NOTIFICATION_DATA NotificationData,
    IN  PVOID Context OPTIONAL)
{
    if (Reason != LDR_DLL_NOTIFICATION_REASON_LOADED) {
        // Unmap path is rare and not performance-critical.
        if (KexData && KexData->LogHandle) {
            KexLogDetailEvent(
                L"The DLL %wZ was unmapped\r\n\r\n"
                L"Full path: \"%wZ\"\r\n"
                L"Base: 0x%p (size: %I32u)",
                NotificationData->BaseDllName,
                NotificationData->FullDllName,
                NotificationData->DllBase,
                NotificationData->SizeOfImage);
        }
        return;
    }

    // Cheap predicate first – avoid logging + ASH work for system DLLs we never rewrite.
    if (!KexShouldRewriteStaticImportsOfDll(
            NotificationData->FullDllName,
            NotificationData->BaseDllName)) {
        return;
    }

    if (KexData && KexData->LogHandle) {
        KexLogDetailEvent(
            L"The DLL %wZ was mapped (will rewrite imports)\r\n\r\n"
            L"Full path: \"%wZ\"\r\n"
            L"Base: 0x%p (size: %I32u)",
            NotificationData->BaseDllName,
            NotificationData->FullDllName,
            NotificationData->DllBase,
            NotificationData->SizeOfImage);
    }

    unless (KexData->IfeoParameters.DisableAppSpecific) {
        AshDllLoadNotification(NotificationData);
    }

    KexRewriteImageImportDirectory(
        NotificationData->DllBase,
        NotificationData->BaseDllName,
        NotificationData->FullDllName);
}
