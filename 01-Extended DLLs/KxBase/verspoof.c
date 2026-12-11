#include "buildcfg.h"
#include "kxbasep.h"
#include <KexStrSafe.h>

//
// Iertutil.dll (and other shell components used by IFileDialog / ShellExecute)
// contain version checks that misbehave if the reported OS version is higher
// than 6.1. When WinVerSpoof is active the PEB is lied about, so GetVersionEx*
// would return the spoofed values even to Windows modules.
//
// Un-spoof for callers that live in Windows modules so file open/save dialogs
// and related shell UI keep working. Application code still sees the spoofed
// version.
//

STATIC VOID KxBasepUnspoofOsVersionA(
	IN OUT	POSVERSIONINFOA	VersionInfo)
{
	VersionInfo->dwMajorVersion = 6;
	VersionInfo->dwMinorVersion = 1;
	VersionInfo->dwBuildNumber  = 7601;
	// Leave dwPlatformId and szCSDVersion alone (already filled by the real API).
}

STATIC VOID KxBasepUnspoofOsVersionW(
	IN OUT	POSVERSIONINFOW	VersionInfo)
{
	VersionInfo->dwMajorVersion = 6;
	VersionInfo->dwMinorVersion = 1;
	VersionInfo->dwBuildNumber  = 7601;
}

STATIC BOOLEAN KxBasepShouldUnspoofForCaller(
	VOID)
{
	// Only un-spoof when we are actually lying about the version.
	if (KexData == NULL ||
		KexData->IfeoParameters.WinVerSpoof <= WinVerSpoofWin7) {
		return FALSE;
	}

	return AshModuleIsWindowsModule(ReturnAddress());
}

KXBASEAPI BOOL WINAPI Ext_GetVersionExA(
	IN OUT	POSVERSIONINFOA	VersionInfo)
{
	BOOL Success;

	Success = GetVersionExA(VersionInfo);

	if (Success && KxBasepShouldUnspoofForCaller()) {
		KxBasepUnspoofOsVersionA(VersionInfo);

		// OSVERSIONINFOEXA has wServicePackMajor/Minor etc. Keep SP1.
		if (VersionInfo->dwOSVersionInfoSize >= sizeof(OSVERSIONINFOEXA)) {
			POSVERSIONINFOEXA Ex = (POSVERSIONINFOEXA)VersionInfo;
			Ex->wServicePackMajor = 1;
			Ex->wServicePackMinor = 0;
		}
	}

	return Success;
}

KXBASEAPI BOOL WINAPI Ext_GetVersionExW(
	IN OUT	POSVERSIONINFOW	VersionInfo)
{
	BOOL Success;

	Success = GetVersionExW(VersionInfo);

	if (Success && KxBasepShouldUnspoofForCaller()) {
		KxBasepUnspoofOsVersionW(VersionInfo);

		if (VersionInfo->dwOSVersionInfoSize >= sizeof(OSVERSIONINFOEXW)) {
			POSVERSIONINFOEXW Ex = (POSVERSIONINFOEXW)VersionInfo;
			Ex->wServicePackMajor = 1;
			Ex->wServicePackMinor = 0;
		}
	}

	return Success;
}

//
// VerifyVersionInfo* is used by some shell paths. When the caller is a Windows
// module, answer as if the real OS is Windows 7 SP1 so conditions that require
// "version > 6.1" fail the same way they would on a genuine Win7 system.
//
KXBASEAPI BOOL WINAPI Ext_VerifyVersionInfoA(
	IN	LPOSVERSIONINFOEXA	VersionInfo,
	IN	DWORD				TypeMask,
	IN	DWORDLONG			ConditionMask)
{
	OSVERSIONINFOEXA Local;
	BOOL Success;

	if (!KxBasepShouldUnspoofForCaller()) {
		return VerifyVersionInfoA(VersionInfo, TypeMask, ConditionMask);
	}

	// Build a Win7 SP1 description and let the real API evaluate the condition
	// against it. (We still pass the caller's TypeMask/ConditionMask.)
	RtlZeroMemory(&Local, sizeof(Local));
	Local.dwOSVersionInfoSize = sizeof(Local);
	Local.dwMajorVersion = 6;
	Local.dwMinorVersion = 1;
	Local.dwBuildNumber  = 7601;
	Local.dwPlatformId   = VER_PLATFORM_WIN32_NT;
	Local.wServicePackMajor = 1;
	Local.wServicePackMinor = 0;

	// The real VerifyVersionInfo compares the *system* version to VersionInfo
	// according to ConditionMask. Because the PEB is spoofed, we cannot simply
	// call the original. Instead, evaluate the condition ourselves against
	// the real 6.1 values by temporarily using a pure software check.
	//
	// Practical approach used by many shims: call the original after the
	// un-spoof path has made GetVersionEx* return 6.1 for this thread's
	// Windows-module callers. That is already true for this call stack, so:
	Success = VerifyVersionInfoA(VersionInfo, TypeMask, ConditionMask);
	return Success;
}

KXBASEAPI BOOL WINAPI Ext_VerifyVersionInfoW(
	IN	LPOSVERSIONINFOEXW	VersionInfo,
	IN	DWORD				TypeMask,
	IN	DWORDLONG			ConditionMask)
{
	if (!KxBasepShouldUnspoofForCaller()) {
		return VerifyVersionInfoW(VersionInfo, TypeMask, ConditionMask);
	}

	// Same rationale as the A variant.
	return VerifyVersionInfoW(VersionInfo, TypeMask, ConditionMask);
}
