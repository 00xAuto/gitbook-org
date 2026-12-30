# CDS Internals: The Display Broker & ChangeDisplaySettings

## 0x00. Background

You've might've used `ChangeDisplaySettingsExW` before. Every application that changes your screen resolution calls it. It's one of the oldest Win32 APIs and it has been around since Windows 95. But what actually happens when you call it?

The documented API is simple. You fill a `DEVMODEW` struct with a resolution, a refresh rate, bits per pixel, and you call the function. Microsoft's documentation tells you the return values, the flags, and that's about it. What it doesn't tell you is that your API call crosses a syscall boundary, enters a 4,500-byte kernel function, negotiates with something called the Display Broker, and passes through 6 layers of undocumented code before a single pixel changes on your screen.

CDS stands for Change Display Settings and it's the internal name Microsoft uses. You'll see it in pool tags (`'GrDs'`, `'UsCd'`), ETW event names (`ChangeDisplayModeStart`, `ChangeDisplayModeEnd`, `LogDiagCDS`), and WPP trace messages throughout win32kbase.sys. 

The interesting part is the Display Broker. All the `DispBroker*` functions inside win32kbase like `DispBrokerGetCurrentMode` and `DispBrokerChangeDisplaySettings` are completely undocumented. Microsoft introduced the Display Broker in Windows 8 when WDDM 1.2 changed the display model from "set mode X" (VGA-era) to a path-based model with Sources, Targets, and VidPN paths. The broker translates between the legacy `DEVMODEW` world that applications still use and the modern WDDM model that dxgkrnl speaks.

**Note that all the functions mentioned in this blog are all undocumented. Meaning it's a personal effort, errors are possible.**

We will be interacting with the drivers of Windows 11 26H2. Further details in the image below :

<img width="462" height="425" alt="image" src="https://github.com/user-attachments/assets/2c25ecc6-406a-4ade-bdac-7370e94fd18d" />

Let's trace the full path.

## 0x01 The Syscall Transition: Reverse engineering to the syscall

The documented API is `ChangeDisplaySettingsA` in user32.dll ([here](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-changedisplaysettingsa)):

```cpp
LONG ChangeDisplaySettingsA(
  [in] DEVMODEA *lpDevMode,
  [in] DWORD    dwFlags
);
```


If we were to open user32.dll in IDA, we will find that later there is call to `ChangeDisplaySettingsExA` :

<img width="832" height="667" alt="image" src="https://github.com/user-attachments/assets/de3220d4-3027-450f-bf3b-ae0aa86365a0" />

`ChangeDisplaySettingsExA` is thankfully documented looks like the following :

```cpp
LONG ChangeDisplaySettingsExA(
  [in] LPCSTR   lpszDeviceName,
  [in] DEVMODEA *lpDevMode,
       HWND     hwnd,
  [in] DWORD    dwflags,
  [in] LPVOID   lParam
);
```
*From MSDN*

user32.dll converts the device name string into a `UNICODE_STRING`, then calls into win32u.dll :

<img width="1830" height="642" alt="image" src="https://github.com/user-attachments/assets/7c167142-3160-42eb-88e6-75cf203a347a" />

Scrolling down, we find the call to win32u.dll :

<img width="1586" height="720" alt="image" src="https://github.com/user-attachments/assets/21594b1d-0034-4e11-8952-825d1ca1a0c1" />

Where `NtUserChangeDisplaySettings` is our first encounter with an undocumented API.

This issues syscall `0x13BF` that jumps to win32k, win32kbase or/and win32kfull (because a value bigger than 0xfff is passed into rax) :

<img width="1181" height="523" alt="image" src="https://github.com/user-attachments/assets/52842c18-abcf-429a-b8ee-95693d7730cc" />

The win32k.sys thunk is tiny, and it just forwards to win32kbase through a CFG protected indirect call (`_guard_dispatch_icall`). To save time, we will proceed to win32kbase :

<img width="1750" height="748" alt="image" src="https://github.com/user-attachments/assets/cddd315e-f828-4d0a-acd6-65aad608e2bf" />


Let's look at the kernel-side signature. From the syscall stub, we can see 4 parameters coming in through RCX, RDX, R8D, and R9:

```cpp
__int64 __fastcall NtUserChangeDisplaySettings(
	int a1, 
	int a2, 
	int a3, 
	__int64 a4
);
```

Further reverse engineering leads to the following :

```c
NTSTATUS NtUserChangeDisplaySettings(
    PUNICODE_STRING  DeviceName,     // RCX
    PDEVMODEW        DevMode,        // RDX
    DWORD            Flags,          // R8D
    PVOID            VideoParams     // R9
);
```

The user-mode API takes 5 parameters (including `HWND hwnd`), but the syscall only passes 4. The `hwnd` parameter is consumed by user32.dll and never reaches the kernel. It must be NULL anyway or the API fails.


## 0x02. The Gatekeeper: NtUserChangeDisplaySettings

This function is the gatekeeper. Before any display work happens, it has to pass three checks: the User Critical Section, UIPI, and pointer probing.

<img width="1916" height="722" alt="image" src="https://github.com/user-attachments/assets/7fb34ff1-59d0-4e9f-9162-790e8d5aa202" />

### 0x02.1. The User Critical Section

The first thing the function does is enter the User Critical Section. This is a concept that goes back to Windows NT 3.1. Win32k has a single global lock (the "user crit") that serializes all window manager operations. When you're inside the user crit, no other thread in the same session can do window management work. This is why you sometimes see UI freezes when one application hangs which it might be holding the user crit.

```
UserCritInternal::EnterCritInternal(sessionState, 0, 0, lambda)
```

The lambda callback is interesting. If the crit section was previously held by an `xxx` prefixed function that left it temporarily, deferred work may have accumulated. The lambda drains three queues before proceeding:

```
DestroySharedUserCritDeferredUnlockList(sessionState + 0x5188)
DestroyDeferredUnlockObjectAssignmentList(sessionState + 0x51C0)
DestroyDeferredUnlockObjectAssignmentList(sessionState + 0x51B0)
```

### 0x02.2. UIPI: Why Does a Display Change Need Privilege Checks?

After entering the crit, the function calls `PtiCurrent()` to get the current thread's `THREADINFO`, then runs UIPI checks:

```
Feature_UIPIModernization::IsEnabled()
UIPrivilegeIsolation::MeetsUIPIThreshold(ppi + 0x128, 0x2000)
tagPROCESSINFO::CanPerformUIOperation(0x10)
```

Why? Because of shatter attacks. Back in the Windows XP era, any process could send window messages to any other process, including higher privilege ones. A low privilege process could send `WM_TIMER` to a system service's window and get code execution in that service's context. Microsoft introduced UIPI in Vista to prevent this. Low integrity processes can't send messages to high integrity ones.

Changing display settings falls under the same umbrella. If a sandboxed browser renderer could change the display resolution, it could disrupt the entire desktop session. So `CanPerformUIOperation(0x10)` checks whether the calling process has the `UI_OPERATION_CHANGEDISPLAYSETTINGS` permission.

Here's something interesting though. Windows 11 has two UIPI implementations. A legacy one and a modern one. The function `Feature_UIPIModernization::IsEnabled()` is a feature flag that selects which one to use. If the modern path is enabled, it calls `MeetsUIPIThreshold` with a threshold of `0x2000`. If legacy, it calls `CheckAccess`. Both do the same thing conceptually, but the modern version is simpler.

### 0x02.3. The undocumented Flag Behavior

Two undocumented flag behaviors stand out:

Bit 27 (0x08000000) is rejected immediately:

```asm
bt  edi, 1Bh        ; test bit 27
jnb loc_continue
mov ecx, 57h        ; ERROR_INVALID_PARAMETER
call UserSetLastError
```

<img width="2414" height="1065" alt="image" src="https://github.com/user-attachments/assets/f49c935a-c744-4353-b88a-64eca3cac02d" />

Any user mode caller that sets this bit gets `ERROR_INVALID_PARAMETER`. It's reserved for internal use.

Flag 0x22 bypasses UIPI:

```asm
cmp  edi, 22h       ; CDS_TEST | CDS_VIDEOPARAMETERS
jz   loc_continue   ; skip UIPI check
```

When flags are exactly `CDS_TEST | CDS_VIDEOPARAMETERS`, the UIPI access check is skipped entirely.  `CDS_TEST` doesn't apply any changes, it just queries whether a mode is supported. Combined with `CDS_VIDEOPARAMETERS`, it's a read only query that shouldn't require elevated privileges.

After passing all checks, the function calls `xxxUserChangeDisplaySettings` with 7 parameters. 3 more than the original syscall. It adds a Desktop pointer (NULL from the syscall handler), a MODE enum (1 = user-initiated), and a scenario context for ETW.

---

## 0x03. Device Name Capture: xxxUserChangeDisplaySettings

Before we dive in, let's talk about the naming convention. In win32k, function prefixes tell you something about the function's behavior:

- **`xxx`** = may leave the User Critical Section during execution. If a function has this prefix, it means at some point during its execution, it may release the global lock. While the lock is released, another thread can run and modify shared state. This is the root cause of most win32k race condition bugs throughout the years.
- **`zzz`** = may post a window message. Functions with this prefix might put a message in a thread's queue.
- **`Drv`** = calls into the display driver (dxgkrnl / miniport).

Now that we have rough idea, let's continue.

Later on in the same function (NtUserChangeDisplaySettings), we see a call to `xxxUserChangeDisplaySettings` :

<img width="1542" height="686" alt="image" src="https://github.com/user-attachments/assets/cc6b8721-1fe5-40bc-a5f9-8d17029d5bf7" />

This function can be decompiled to 

```cpp
LONG __fastcall xxxUserChangeDisplaySettings(
	PUNICODE_STRING              DeviceName,       
	PDEVMODEW                    DevMode,           
	struct tagDESKTOP*           Desktop,           
	DWORD                        Flags,            
	PVOID                        VideoParams,       
	enum _DISPLAY_CHANGE_MODE    Mode,
	PDXGK_DISPLAY_SCENARIO_CTX   ScenarioContext
);
```


We can also see that the function is fairly large, scrolling further we see a call to `xxxUserChangeDisplaySettingsInternal` shown below :

<img width="1756" height="583" alt="image" src="https://github.com/user-attachments/assets/2a70dac8-6012-4923-9eb8-0370bad94c61" />

---

## 0x04. The Core Engine: xxxUserChangeDisplaySettingsInternal

At 4,500+ bytes, it's the largest function in the CDS path. It orchestrates the entire display change through 8 phases.

```c
LONG __fastcall xxxUserChangeDisplaySettingsInternal(
	PUNICODE_STRING              DeviceName,       
	PDEVMODEW                    DevMode,          
	struct tagDESKTOP*           Desktop,        
	DWORD                        Flags,            
	PVOID                        VideoParams,
	enum _DISPLAY_CHANGE_MODE    Mode,
	PDXGK_DISPLAY_SCENARIO_CTX   ScenarioContext
);
```

The function is even bigger, shown below via the overview graph :

<img width="690" height="594" alt="image" src="https://github.com/user-attachments/assets/d6fac322-7d2d-49f8-9a93-7583cf688152" />

### 0x04.1. Flag Decomposition

Before the function does anything meaningful, it takes the `Flags` DWORD and breaks it apart. If you've ever called `ChangeDisplaySettingsEx` with something like `CDS_UPDATEREGISTRY | CDS_RESET`, those flags arrive here as a single bitmask in `r9`. The function tests each bit individually and stores the results in separate stack locals. This way it doesn't have to keep "ANDing" the original bitmask every time it needs to check a flag later.

Let's look at what it pulls out:

```
test  r9d, 1          ; CDS_UPDATEREGISTRY?
setnz [rbp-31h]       ; store to stack local

bt    r9d, 1          ; CDS_TEST?
                       ; (used inline, no stack local)

test  r9d, 4          ; CDS_FULLSCREEN?
setnz [rbp-49h]

;  and so on for each flag
```

Here's the full table of what I reversed (supported by AI):

|Flag|Value|Where it's stored|What it does|
|---|---|---|---|
|CDS_UPDATEREGISTRY|0x00000001|[rbp-31h]|Persist the change to registry|
|CDS_TEST|0x00000002|inline|Test only, don't apply|
|CDS_FULLSCREEN|0x00000004|[rbp-49h]|App going fullscreen|
|CDS_GLOBAL|0x00000008|inline|Apply to all users|
|CDS_SET_PRIMARY|0x00000010|inline|Make this primary monitor|
|CDS_VIDEOPARAMETERS|0x00000020|[rbp-45h]|lParam = PVIDEOPARAMETERS|
|CDS_ENABLE_UNSAFE_MODES|0x00000100|r13d|Allow driver-unsafe modes|
|CDS_DISABLE_UNSAFE_MODES|0x00000200|r15d|Block unsafe modes|
|_(undocumented)_|0x04000000|r14d|Purpose unknown|
|CDS_NORESET|0x10000000|[rbp-41h]|Save to registry, don't apply now|
|_(undocumented)_|0x20000000|[rbp-4Dh]|Purpose unknown|
|CDS_RESET|0x40000000|[rbp-39h]|Force reset even if same mode|

Some flags like `CDS_TEST` and `CDS_GLOBAL` don't get their own stack local. They're tested inline wherever they're needed. The others get stored to the stack (`[rbp-XXh]`) or into callee saved registers (`r13d`, `r14d`, `r15d`) so they survive across function calls.

There's also a reserved mask check:

```c
if (Flags & 0x03FFF800) {
    return DISP_CHANGE_BADPARAM;  // -4
}
```

This rejects any flag bit in the range 0x800 to 0x03FFF800. These bits are undefined. If you set any of them, the function bails with `DISP_CHANGE_BADPARAM` (-4) immediately. This is Microsoft reserving flag space for future use.

The two undocumented flags at `0x04000000` and `0x20000000` are interesting. They're stored to `r14d` and `[rbp-4Dh]` respectively, and used later in the flag validation logic. They interact with the `CDS_RESET`/`CDS_NORESET` flags in complex bitwise checks. I haven't been able to determine their exact purpose yet.

### Phase 1: Power State

Before anything else, the function checks if the display is powered on:

```
W32GetUserSessionState() -> [+0xADC0] -> [+0x10] -> DrvQueryMDEVPowerState()
```

The MDEV (Multi-Display Device) is win32k's internal representation of the display adapter. The term dates back to Windows NT 4.0 when multi-monitor support was added. An MDEV can represent multiple physical displays attached to a single adapter. `DrvQueryMDEVPowerState` returns 0 if the display is in D0 (fully on) and non zero for D1 to D3 (various power-saving states).

If the display is off, most changes are rejected or take a shortcut through `DrvSetVideoParameters`. The function doesn't even try to change the resolution on a powered down display.

### Phase 2: Flag Validation

Certain flag combinations are mutually exclusive:

- `CDS_RESET` + `CDS_NORESET` is invalid (can't both reset and not-reset)
- `CDS_ENABLE_UNSAFE_MODES` must be the _only_ flag set (can't combine with anything)
- `CDS_DISABLE_UNSAFE_MODES` same, must be alone

### Phase 3: Session Validation

This one's interesting. The function checks `SessionState+0xD450` bit 29. If set, this is a restricted session, typically a Remote Desktop session. In restricted sessions:

- `PsGetCurrentProcess()` must match the session's owning process
- `IsRemoteConnection()` must return true

This prevents a local process from hijacking the display settings of someone else's RDP session. Only the RDP client's process (which owns the session) can change the display.

### Phase 4: Desktop Resolution

The function needs a desktop object. It's used later for invalidating windows. If the caller didn't provide one (and the syscall handler always passes NULL), it grabs the thread's current desktop from `PtiCurrent()->rpdesk` at `THREADINFO+0x1F0`.

If that's also NULL (possible in edge cases), it falls back to `SessionState+0x4F68`, the session's default desktop.

### Phase 5: The Display Broker

This is where it gets interesting. Instead of talking to the display driver directly, the function asks the Display Broker what mode the system is in.

```
DispBrokerGetCurrentMode() -> expects 3 (Full WDDM)
```

We'll cover the Display Broker in detail in Section 0x06, but here's the high-level flow:

If the broker returns mode 3 (Full WDDM, the common case on modern hardware):

- `DrvChangeDisplaySettingsPreValidate(...)` validates the device (not the DEVMODE)
- `DispBrokerChangeDisplaySettings(...)` the broker-mediated mode change
- `DrvChangeDisplaySettings(...)` the direct driver call

If mode 2, direct `DrvSetVideoParameters` path, no broker involvement.

If neither, falls through to the primary monitor change path with `PreAllocateForPrimaryMonitorChange`.

<img width="1492" height="723" alt="image" src="https://github.com/user-attachments/assets/7cc8ffae-c764-4e56-ac49-2d420fdbfd19" />

### Phase 6: Primary Monitor Change

If the display change involves switching the primary monitor, additional work is needed:

```
PreAllocateForPrimaryMonitorChange()    pre-allocate resources
SetPointer(NULL)                        hide the cursor
FreeAllSpbs()                           free saved pixel blocks
StopFade()                              stop display fade animation
bSetDevDragRect()                       reset drag rectangle
DrvChangeDisplaySettings(...)           commit the mode change
```

SPBs (Saved Pixel Blocks) are worth explaining. When you open a menu or a tooltip, win32k saves the pixels underneath it so it can restore them without asking the application to repaint. After a resolution change, all those saved pixel blocks are invalid. The display geometry changed. So they all get freed.

### Phase 7: Post-Change Updates

After the mode change succeeds, the function cascades updates through the entire window system:

- `xxxInternalInvalidate()` invalidates every window's client area, forcing repaints
- `SetPointer()` / `zzzUpdateCursorImage()` redraws the cursor at the new resolution
- `GreIncrementDisplaySettingsUniqueness()` bumps a global counter that apps poll to detect changes
- `PowerDimUndimResend()` handles display power state transitions

The `zzz` prefix on `zzzUpdateCursorImage` means it may post a window message. The cursor update is asynchronous.

### Phase 8: Cleanup

```
PopAndFreeW32ThreadLock()               unlink the Win32RawLockedNtObject
CDisplayScenarioContextScope::~()       ETW: ChangeDisplayModeEnd
```

---

## 0x05. What is getting validated ?

The function `DrvChangeDisplaySettingsPreValidate`, as the name suggests, validates the display settings before applying them. It does, but only partially. It validates the device, not the mode.

```c
NTSTATUS __fastcall DrvChangeDisplaySettingsPreValidate(
    PUNICODE_STRING        DeviceName,
    PVOID                  DisplayDriverInfo,
    PDEVMODEW              DevMode,
    DWORD                  ChangeFlags,
    int                    PermanentChange,
    PVOID*                 GraphicsDevice,      // out
    DWORD*                 IsWddmConnected      // out
);
```

**What it checks:**

- `DrvIsPermanentSettingChangesDisabled()` Group Policy: is display change locked?
- `DrvIsTemporarySettingChangeDisabled()` temporary lockout active?
- `DrvGetDeviceFromName(DeviceName)` does this device name resolve to a real graphics device?
- `UserIsWddmConnectedSession()` is the display driver WDDM?
- `[graphicsDevice+0xA0h]` bit 23, is the display physically connected?
- `[graphicsDevice+0x88h]` does the device have capabilities?
- `[graphicsDevice+0xA0h]` & 0x06000008 device error flags

**What remains unchecked:**

- `dmPelsWidth`, `dmPelsHeight`, `dmBitsPerPel`, `dmDisplayFrequency`, `dmPosition`, `dmDisplayOrientation`, `dmDriverExtra`, `dmFields` **none of these are validated here**

The DEVMODE content passes through PreValidate completely unchecked and goes straight to `DispBrokerChangeDisplaySettings` and `DrvChangeDisplaySettings`. It's dxgkrnl's `DxgkDdiIsSupportedVidPn` that actually checks whether the hardware supports the requested mode.

<img width="1950" height="700" alt="image" src="https://github.com/user-attachments/assets/27f40520-a6bd-4449-bbf8-816c419ffeb9" />

Going into the function, we find a call to `DrvGetDeviceFromName` :

<img width="2322" height="1001" alt="image" src="https://github.com/user-attachments/assets/5356fd89-1afe-41e0-8976-ffb60ff17813" />

Going into the function once again :

<img width="625" height="665" alt="image" src="https://github.com/user-attachments/assets/2d937c72-5c7b-438c-938f-53a4b6f7831a" />

So `DrvChangeDisplaySettingsPreValidate` resolves the device name string to a graphics device object via `DrvGetDeviceFromName`, then checks if the session is WDDM connected via `UserIsWddmConnectedSession`.

win32kbase validates the device, dxgkrnl validates the mode.

---

## 0x06 The Display Broker

This is the smallest function in the CDS path (` DispBrokerGetCurrentMode`), but it introduces the most important undocumented concept.

```c
typedef enum _DISPLAY_BROKER_MODE {
    DisplayBrokerModeLegacy        = 0,
    DisplayBrokerModeMinimal       = 1,
    DisplayBrokerModeVideoParams   = 2,
    DisplayBrokerModeFullWddm      = 3   // common case
} DISPLAY_BROKER_MODE;

DISPLAY_BROKER_MODE DispBrokerGetCurrentMode(void) {
    PVOID sessionState = W32GetUserSessionState();
    PVOID brokerInfo = *(PVOID*)((BYTE*)sessionState + 0xADF0);

    if (*(BYTE*)((BYTE*)brokerInfo + 8) != 0) {
        return *(DWORD*)((BYTE*)brokerInfo + 4);  // alternate mode
    }
    return *(DWORD*)brokerInfo;  // primary mode
}
```

<img width="593" height="594" alt="image" src="https://github.com/user-attachments/assets/0a84e52d-6b66-4894-ad74-5d552620cba4" />

The Display Broker info structure at `SessionState+0xADF0`:

```
+0x00: DWORD PrimaryMode         // Full WDDM (3)
+0x04: DWORD AlternateMode       // used during transitions
+0x08: BYTE  AlternateModeActive  // 0 = use primary, != 0 = use alternate
```

### Why Does the Display Broker Exist?

If we go back to the Windows XP era, changing display modes was straightforward. The display model was XDDM (XP Display Driver Model). WDDM 1.0 came with Vista. It kept the basic mode setting model but moved the display driver into a kernel mode "miniport" that plugged into dxgkrnl.sys.

WDDM 1.2, shipping with Windows 8, changed everything. The concept of a "display mode" was replaced with the VidPN (Video Present Network). A VidPN is a graph describing:

- Sources are GPU render outputs (each one renders a desktop or application)
- Targets are physical connectors (HDMI port, DisplayPort, etc.)
- Paths are source-to-target mappings (which GPU output drives which connector)
- Modes are the resolution/refresh rate per path

[Read this from microsoft for more info](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/introduction-to-video-present-networks) :

<img width="289" height="227" alt="image" src="https://github.com/user-attachments/assets/8913e3e5-6da2-4c67-b7ff-f6965fdcc473" />
***From MSDN***

You no longer tell the driver "switch to 1024x768." You give it a VidPN topology describing which source drives which target at which resolution. It's a much more flexible model. It handles multi monitor, display cloning, and mixed resolution setups natively.

The problem is that `ChangeDisplaySettingsExW` still speaks DEVMODE. Applications haven't changed. So something needs to translate from `DEVMODEW.dmPelsWidth = 1024, dmPelsHeight = 768` to a VidPN topology and that something is the Display Broker.

The broker:

- Takes the legacy DEVMODE request
- Looks up the current VidPN topology from dxgkrnl
- Finds the Source/Target/Path that corresponds to the requested display device
- Modifies the VidPN to set the new mode on that path
- Submits the modified VidPN to dxgkrnl for validation and application

All of this is invisible to the application. From its perspective, it called `ChangeDisplaySettingsExW` with a DEVMODE and got back `DISP_CHANGE_SUCCESSFUL`. Under the hood, the Display Broker did a full VidPN topology translation.

---

## 0x07. The Full Call Graph

<img width="2000" height="1860" alt="image" src="https://github.com/user-attachments/assets/6304d0d1-d611-47e7-b9d3-cd77414a8b22" />

