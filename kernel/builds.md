


## Valid CFG calls on Windows 11 26H2 :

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

### Windows 11 22H2 :

<img width="1148" height="898" alt="image" src="https://github.com/user-attachments/assets/23805950-e615-492e-8a65-daa97054c6bd" />

```powershell
PS C:\Users\n00b\Desktop> .\harness.exe

[ntdll.dll]
  0x0002A150 LdrLoadDll
  0x0007D780 LdrQueryImageFileExecutionOptionsEx
  0x00084220 LdrGetProcedureAddress
  0x00086990 WinSqmIsOptedIn
  0x000890C0 RtlDebugPrintTimes
  0x0009E340 RtlUnhandledExceptionFilter
  0x0009E910 NtdllDefWindowProc_A
  0x0009E920 NtdllDefWindowProc_W
  0x0009E9D0 NtdllDialogWndProc_A
  0x0009E9E0 NtdllDialogWndProc_W
  0x0009ECE0 ZwCallbackReturn
  0x0009EF60 ZwQueryInformationProcess
  0x0009F0A0 ZwQueryVirtualMemory
  0x0009F140 ZwMapViewOfSection
  0x0009F2A0 ZwOpenFile
  0x0009F320 ZwOpenSection
  0x0009F3E0 ZwQueryAttributesFile
  0x0009F580 ZwCreateSection
  0x0009FE50 ZwCallEnclave
  0x000A0090 ZwContinueEx
  0x000A0B70 ZwGetCurrentProcessorNumber
  0x000A0B90 ZwGetCurrentProcessorNumberEx
  0x000A2630 ZwTestAlert
  0x000A29D0 RtlInterlockedPopEntrySList
  0x000A3B70 RtlRaiseExceptionForReturnAddressHijack
  0x000A49E0 _setjmpex
  0x000D64E0 LdrAppxHandleIntegrityFailure
  0x000D8080 DbgUiRemoteBreakin
  0x000E1DA0 RtlCommitDebugInfo
  0x000E2780 RtlSetProcessDebugInformation
  0x000E2EF0 RtlpQueryProcessDebugInformationRemote
  0x000E76B0 WerReportExceptionWorker
  0x000F0E80 RtlMapSecurityErrorToNtStatus
  0x0010EDF0 RtlRaiseStatus
  0x0012F010 RtlAllocateMemoryBlockLookaside
  0x0012F0F0 RtlAllocateMemoryZone
  0x0012F150 RtlFreeMemoryBlockLookaside

[kernel32.dll]
  0x00004D40 BaseSetLastNTError
  0x00014090 LoadLibraryExW <--
  0x00018350 LoadLibraryExA <--
  0x00018EE0 LoadLibraryW <--
  0x000195C0 LoadLibraryA <--
  0x00019980 BaseIsAppcompatInfrastructureDisabledWorker

[kernelbase.dll]
  0x000227E0 LoadLibraryExA <--
  0x00026600 LoadLibraryExW <--
  0x0002D470 DeleteFileW
  0x00049FA0 GetTempPath2W
  0x0004A2F0 GetTempPathW
  0x0006A080 BasepAdjustObjectAttributesForPrivateNamespace
  0x0007E360 DelayLoadFailureHook
  0x00081C80 LoadLibraryW <--
  0x00083410 LoadLibraryA <--
  0x0008A580 FreeResource
  0x00092C80 WerpNotifyUseStringResource
  0x00093D70 LoadAppInitDlls
  0x00093DC0 _amsg_exit
  0x000B8190 _purecall
  0x0010BDD0 DebugBreak
  0x001465F0 CtrlRoutine
  0x0015B5F0 UnhandledExceptionFilter

callable:12983 exported:60 interesting:8
```
