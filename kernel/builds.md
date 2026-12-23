


Valid CFG calls on Windows 11 26H2 :

**NOTE : You can use the binary to find them in different windows builds (which will have different results, listing for all windows builds here is not necessary).**

```powershell
PS C:\Users\admin\Desktop> .\harness.exe

[ntdll.dll]
  0x00002710 LdrQueryImageFileExecutionOptionsEx
  0x0001CEA0 RtlEnterCriticalSection
  0x0001CFA0 RtlLeaveCriticalSection
  0x0001D390 RtlRaiseStatus
  0x00030440 RtlAcquireSRWLockShared
  0x00031240 RtlAllocateHeap
  0x0003AD30 RtlAcquireSRWLockExclusive
  0x0003E550 LdrLoadDll
  0x00076540 TpReleaseWork
  0x00077CB0 TpStartAsyncIoOperation
  0x0007F850 LdrGetProcedureAddress
  0x000BB710 LdrAppxHandleIntegrityFailure
  0x000C2710 TpCallbackUnloadDllOnCompletion
  0x000D27F0 RtlCompareUnicodeString
  0x000E1060 TpPostWork
  0x000FA550 __misaligned_access
  0x00103270 WinSqmStartSqmOptinListener
  0x00108310 WinSqmSetEscalationInfo
  0x0010CA60 RtlCommitDebugInfo
  0x00138FE0 DbgUiRemoteBreakin
  0x00139FE0 RtlSetProcessDebugInformation
  0x0013A330 RtlpQueryProcessDebugInformationRemote
  0x0013A9B0 WerReportExceptionWorker
  0x0013E690 RtlMapSecurityErrorToNtStatus
  0x0014C6D0 RtlUnhandledExceptionFilter
  0x00162B70 LdrHotPatchNotify
  0x00166090 NtdllDefWindowProc_A
  0x001660A0 NtdllDefWindowProc_W
  0x00166150 NtdllDialogWndProc_A
  0x00166160 NtdllDialogWndProc_W
  0x00166480 ZwCallbackReturn
  0x00166700 ZwQueryInformationProcess
  0x00166840 ZwQueryVirtualMemory
  0x001668E0 ZwMapViewOfSection
  0x00166A40 ZwOpenFile
  0x00166AC0 ZwOpenSection
  0x00166B80 ZwQueryAttributesFile
  0x00166D20 ZwCreateSection
  0x00167630 ZwCallEnclave
  0x00167870 ZwContinueEx
  0x00168350 ZwGetCurrentProcessorNumber
  0x00168370 ZwGetCurrentProcessorNumberEx
  0x00169E50 ZwTestAlert
  0x0016A170 RtlInterlockedPopEntrySList
  0x0016AA50 RtlRaiseExceptionForReturnAddressHijack
  0x0016B900 _setjmpex
  0x00175010 RtlAllocateMemoryBlockLookaside
  0x00175140 RtlAllocateMemoryZone
  0x001751A0 RtlFreeMemoryBlockLookaside
  0x00177030 memset

[kernel32.dll]
  0x0000EAD0 BaseSetLastNTError
  0x0003C7B0 LoadLibraryExW <--
  0x0003F620 LoadLibraryW <--
  0x0003F9F0 LoadLibraryExA <--
  0x00042BE0 LoadLibraryA <--
  0x00044A10 VerifyConsoleIoHandle
  0x000586F0 UTUnRegister
  0x00058700 SetConsoleMaximumWindowSize

[kernelbase.dll]
  0x00019530 LoadLibraryExW <--
  0x00065AA0 FreeEnvironmentStringsW
  0x000BA7D0 BasepAdjustObjectAttributesForPrivateNamespace
  0x000C7900 CtrlRoutine
  0x000D4BC0 DeleteFileW
  0x000E5930 LoadLibraryExA <--
  0x000EDDE0 DelayLoadFailureHook
  0x000EF050 LoadLibraryA <--
  0x000EF850 GetTempPathW
  0x000FA410 LockResource
  0x000FCC50 LoadLibraryW <--
  0x0010F8D0 UnhandledExceptionFilter
  0x001116A0 SpecialMBToWC
  0x00113710 DebugBreak
  0x0011E090 GetTempPath2W
  0x0011FD40 _amsg_exit
  0x001254E0 GetCurrentProcess
  0x001259E0 SetHandleCount
  0x00126EB0 _purecall
  0x0012C7F0 WerpNotifyUseStringResource
  0x0013B260 RegLoadMUIStringA
  0x0014E4F0 ProductIdFromPackageFamilyName
  0x00182340 GetMemoryNumaPerformanceInformation
```
