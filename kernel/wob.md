# Investigating the Work-On-Behalf  (WOB) object

## 0x00. Background

In this blog, I will be mainly studying an undocumented feature called WOB. Which is a native API system call introduced in an older version of windows 11 26H1 to manage WOB (Work On Behalf) tickets. Although some information is documented here [ergrelet/windiff](https://github.com/ergrelet/windiff/blob/master/docs/windows11-base-version-diffs/05-25H2-to-26H1.md), there is no documentation of the parameters of this native API at all other than just theoretical stuff.  

In this blog, I will be investigating a largely undocumented Windows kernel mechanism known as Work-On-Behalf (WOB), with a particular focus on its associated native API, NtManageWobTicket (which will be our "entry point"). This system call was identified in Windows 11 26H1, as shown in the version comparison available here [ergrelet/windiff](https://github.com/ergrelet/windiff/blob/master/docs/windows11-base-version-diffs/05-25H2-to-26H1.md). Although its existence has been documented, little public information is available regarding its parameters, internal implementation, or the underlying WOB mechanism. Throughout this research, we will reverse engineer the relevant Windows kernel routines to understand how WOB tickets are constructed, resolved, and consumed, as well as how Work-On-Behalf relationships interact with thread scheduling, Quality of Service (QoS), and resource accounting within the Windows kernel.

The API "`NtManageWobTicket`" resides in ntdll.dll, with a syscall that leads to ntoskrnl.exe.

The targeted Windows build :

<img width="524" height="462" alt="image" src="https://github.com/user-attachments/assets/e6d83cf2-59dc-4678-ace2-08442be7186e" />

### WOB from a High level perspective

Work-On-Behalf (WOB) is an internal Windows kernel mechanism that allows a thread to perform work on behalf of another thread while taking aspects of the originating thread's execution context into consideration. In a modern operating system, operations are frequently delegated across threads, processes, system services, and asynchronous workers, meaning that the thread performing an operation is not necessarily the thread that originally requested it. WOB provides a mechanism for representing this relationship, allowing Windows to associate delegated work with the originating thread and account for its scheduling requirements. Based on the findings presented in this research, the mechanism interacts with several kernel subsystems, including thread scheduling, priority management, Quality of Service (QoS), object reference management, and resource accounting. Although some internal routines refer to this association as container impersonation, it should not be confused with conventional Windows access-token impersonation. At a high level, WOB enables the operating system to maintain execution-related context across delegated workloads, rather than treating every participating thread as an entirely independent execution entity. Despite its presence within the Windows kernel, the mechanism and its associated native interfaces remain largely undocumented, making their internal implementation an interesting subject for reverse-engineering research.

Let's start by reversing and gather as much information as we can from reversing both files.
## 0x01. Hunting for `NtManageWobTicket`

If we find the ntdll.dll file in the latest version or 26H1, we will find the following API named `ZwManageWobTicket` as shown below :

<img width="1220" height="557" alt="image" src="https://github.com/user-attachments/assets/b82f3c7d-007c-4b7c-949a-d03116b2b443" />

If we look closely, we see that we have a `mov` instruction that moves 0x11C to eax, which indicates a syscall that transitions to ntoskrnl.exe :

<img width="517" height="296" alt="image" src="https://github.com/user-attachments/assets/8177bd0d-99c7-459a-9db7-feb9296d8472" />

If we recall correctly, anything in between 0x0000 to 0x0FFF and gets moved to eax is going to go to ntoskrnl.exe later. So we will need to pull up ntoskrnl and inspect the function starting with `Nt`, being `NtManageWobTicket` :

<img width="1868" height="746" alt="image" src="https://github.com/user-attachments/assets/0cc85114-6d82-4510-8685-d207cd949070" />

If we decompile, we will see that the API takes 4 arguments above, and then the rest of the assembly decompiled :

<img width="932" height="637" alt="image" src="https://github.com/user-attachments/assets/42940473-cfcc-459f-9a5f-c5ed0be12dd3" />

We will end up with the following format :

```cpp
__int64 __fastcall NtManageWobTicket(
	int a1, 
	void *a2, 
	unsigned int a3, 
	_DWORD *a4
);
```

Reading the decompiled code, we will see that a1 (the first int argument) is being checked with 0 :

<img width="1934" height="1035" alt="image" src="https://github.com/user-attachments/assets/6369a327-a8aa-49de-b4ee-32d674f1a673" />

Assuming it doesn't equal zero, we another condition that compares it with one. If a1 is equal to 1, we see that It calls `PspQueryWobTicketPriority` (More on that on the next chapter), which is another completely undocumented API.  

It takes 4 parameters, a2 (the second parameter passed into `NtManageWobTicket`), The PreviousMode of the current thread, a3 (the third parameter passed into the `NtManageWobTicket`), and finally, a4, which is defined above as `v9[0] = 0`. Shown below :

<img width="1867" height="908" alt="image" src="https://github.com/user-attachments/assets/0ff5a62b-1686-4008-b2a2-f73d4c15a4a1" />

If a1 doesn't equal 0 or 1, It returns a status code into `WobTicketPriority`, `0xC0000003`, which basically means `STATUS_INVALID_INFO_CLASS`.

<img width="973" height="420" alt="image" src="https://github.com/user-attachments/assets/7fc0f226-31c5-46cd-a46c-8861d6744c1e" />

**Note: `Psp` prefix stands for the Process Structure subsystem (`Ps`).**
Now, if a1 originally was equal to zero,  it will call `PspQueryWobTicketQos` with the same exact parameters of the `PspQueryWobTicketPriority` earlier if the original value of a1 was 1, which is another completely undocumented API.

From the analysis above, we can conclude one very important thing about the first argument, which is that It could only either be a one or a zero.

So, our new format will be the following :

```cpp
__int64 __fastcall NtManageWobTicket(
	int a1, // 1 or 0 | Operation selection  
	void *a2, // Since it's void *, we can assume that it's a pointer that can store a memory address
	unsigned int a3, 
	_DWORD *a4
);
```

After the if statements conclude, I saw the next block of code which mostly contains checks :

<img width="973" height="420" alt="image" src="https://github.com/user-attachments/assets/e1e4c294-d1ae-48e7-97e2-e86e4eddcb77" />

We first see `v7 = 0`, which was was defined above as `unsigned int v7; // ebx`. 

Then the function continues with `WobTicketPriority`, if it's less than zero, `WobTicketPriority` is set to zero.

Another check is on a4, which is if it's a `NULL` value, another statement is used to check if the PreviousMode bit is not equal zero (if it;'s user-mode basically), if that is true, the it continues to use `RtlWriteULongToUser` found [here](https://learn.microsoft.com/lb-lu/windows-hardware/drivers/ddi/usermode_accessors/nf-usermode_accessors-rtlwriteulongtouser) (Documented),  with 2 parameters shown below (from MSDN):

```cpp
VOID RtlWriteULongToUser(
  volatile ULONG *Address,
  ULONG          Value
);
```

<img width="496" height="346" alt="image" src="https://github.com/user-attachments/assets/bd05c398-b495-4641-bb36-76a7c1b620b1" />

This function assumes that a4 has a stored value. `a4` is passed as an address (which could be null), and then value which in our case is zero,

If this the Previous Mode bit is equal to zero, It will pass 0 to the value the address of a4 is pointing to. Finally, the return value will be v7, which can be either 0 or a negative value.

looking at our final struct, we see that we gathered a lot of information about the struct.

```cpp
__int64 __fastcall NtManageWobTicket(
	int a1, // 1 or 0 | Operation selection 
	void *a2, // Since it's void *, we can assume that it's a pointer that can store a memory address
	unsigned int a3, // Could be a flag. We will come back for a3 later. (size ?)
	_DWORD *a4 // NULL or an address (It was passed as the first parameter in # RtlWriteULongToUser, which is an address)
);
```

Let's now look at `PspQueryWobTicketQos` and `PspQueryWobTicketPriority`.




## 0x02. Debugging

I started by looking into `Wob` functions shown below :

<img width="1176" height="660" alt="image" src="https://github.com/user-attachments/assets/eee1069a-937a-4029-95fd-3dfc761e19a2" />

Our target is : `0xfffff806d4791500 nt!NtManageWobTicket`

I created a trigger poc, in which it triggered the function `NtManageWobTicket`, which means that we can now inspect the parameters of `NtManageWobTicket`!

***Note that I have passed the size of the buffer array to be 0x10, which is important for the next part***: 

<img width="801" height="352" alt="image" src="https://github.com/user-attachments/assets/9d6b6745-eb0d-4a74-9535-14e39a74642a" />
<img width="1386" height="593" alt="image" src="https://github.com/user-attachments/assets/d93cba1a-35e3-49c9-ba80-f327220e2e1d" />

Going back to our call to `PspQueryWobTicketPriority`, we will see that it uses the same a3 from the `NtManageWobTicket` in the  `PspQueryWobTicketPriority`, so if we look at a3, which is r8, we should see that r8 will hold the 0x10 from the size of the buffer array! Hence, r8 is actually the size of the input.

<img width="839" height="484" alt="image" src="https://github.com/user-attachments/assets/f34aabf7-d96a-4bc5-822d-cf2f51ecda0d" />

So for our updated description of the function, we should confirm that :

```cpp
long long NtManageWobTicket(
	int a1, // 1 or 0 | Operation selection 
	void *a2, // Address
	unsigned int a3, // size
	DWORD *a4 // NULL or an address (It was passed as the first parameter in # RtlWriteULongToUser, which is an address)
);
```


Or 


```cpp
#include <stdint.h>
. . .
int64_t NtManageWobTicket(
	int a1, // 1 or 0 | Operation selection 
	void *a2, // buffer address
	unsigned int a3, // buffer size
	_DWORD *a4 // NULL or an address
);
```


Both callees take the same shape: `(a2, PreviousMode, a3, a4)`. Debugging confirmed `a3` is the buffer size, triggering the syscall with a `0x10`-byte buffer, `r8` (the `a3` slot) showed `0x10` inside `PspQueryWobTicketPriority`.


## 0x03. Ticket construction

The ticket itself is built by `PsEncodeThreadWorkOnBehalfTicket`:

```cpp
__int64 __fastcall PsEncodeThreadWorkOnBehalfTicket(__int64 a1, _DWORD *a2)
{
    *a2    = *(_DWORD *)(a1 + 0x510); // Cid.UniqueThread
    a2[1]  = *(_DWORD *)(a1 + 0x4C0); // low DWORD of CreateTime

    __int64 result = PspWorkOnBehalfEncodingKey;
    *(_QWORD *)a2 ^= PspWorkOnBehalfEncodingKey;
    return result;
}
```

<img width="1995" height="703" alt="image" src="https://github.com/user-attachments/assets/5756f5b1-3e79-4eb7-8954-1af9e99a911d" />

So a ticket is:

```
Ticket = ( (uint64_t)(uint32_t)CreateTime << 32 | Cid.UniqueThread ) XOR PspWorkOnBehalfEncodingKey
```

Combining a thread ID with a slice of its creation time gives the resolver a way to detect identifier reuse, Windows recycles thread IDs after a thread exits, so the raw ID alone isn't a safe long-term reference. Note only the **lower 32 bits** of `CreateTime` are kept, not the full 64-bit timestamp.

`PspWorkOnBehalfEncodingKey` is a global at a fixed `PAGEDATA` offset. Its runtime-initialized value, and how it's seeded are still open. (see [0x08](##0x08)).

<img width="762" height="212" alt="image" src="https://github.com/user-attachments/assets/6269f85f-f324-48a4-b440-65af992938e2" />
*By draw.io*


## 0x04. Ticket resolution

`PspThreadFromTicket` reverses the encoding and resolves the ticket back to a live thread:

```cpp
v35 = PspWorkOnBehalfEncodingKey ^ *a1; // line 36 in ntoskrnl
 . . .
if ( (v35 & 0x3FC) != 0 // line 40
    && (v9 = (_QWORD *)ExpLookupHandleTableEntry(a1: PspCidTable, a2: (int)v35), v10 = v9, v9 != nullptr) )
```

`ExpLookupHandleTableEntry` returns a raw handle-table entry address, not the thread object itself, further synchronization and reference-acquisition logic resolves the actual object from there.

After lookup, the resolver runs several checks before accepting the thread:

- for Object type == `6`,  Resolved entry isn't actually a thread object
- Not `PsIdleProcess`, Ticket can't resolve to an idle-process thread
- `CrossThreadFlags.Terminated == 0`, Thread has already exited
- `PsIsProcessInSilo` (current server silo), Cross-silo resolution
- Creation-time match (upper DWORD), Stale ticket whose thread ID has been reused

Only after all of these pass does it return the thread object.

<img width="1084" height="518" alt="image" src="https://github.com/user-attachments/assets/3570295d-83d8-45f7-8e05-062b39e8cef2" />

## 0x05. The consumers

**`PspQueryWobTicketPriority`** resolves a ticket and returns the resolved thread's scheduling priority via `KeQueryPriorityThread`, in a 16-byte buffer, releasing the thread reference afterward.

<img width="1913" height="736" alt="image" src="https://github.com/user-attachments/assets/3b1b0029-c22a-48ba-b8cb-de89cec20b6f" />

**`PspQueryWobTicketQos`** requires the first DWORD of its input to equal `1`, resolves the ticket from the second QWORD, then reads a byte at offset `0x204` of the resolved thread and uses it as an index into a global table (`qword_2B808`). Offset `0x204` on `_KTHREAD` is `BamQosLevel`:

```
kd> dt nt!_KTHREAD BamQosLevel
   +0x204 BamQosLevel : UChar
```

The mapping table's individual value semantics are unresolved.
## 0x06. The relationship: `_ETHREAD.WorkOnBehalfThread`

```
kd> dt nt!_ETHREAD WorkOnBehalfThread
   +0x650 WorkOnBehalfThread : Ptr64 Void
```

A getter, `PsGetWorkOnBehalfThread`, which confirms this is a real object association:

<img width="1101" height="789" alt="image" src="https://github.com/user-attachments/assets/9e014eb2-09ea-4de0-96fa-7500e4d094ee" />

Where `ObfReferenceObjectWithTag(Object, 'dltC');` has tag bytes: 'C','l','t','d', and result holds `ETHREAD+0x650`.

A current thread reading its own association gets the raw pointer with no extra reference, reading another thread's association takes the shared spinlock and conditionally acquires a reference, signaled via the output flag.

## 0x07. Establishing the relationship

The actual setter is reached through NtSetInformationThread, under ThreadInformationClass == 44 (ThreadWorkOnBehalfTicket). This value is named in System Informer's phnt headers, but not in Microsoft's own documentation, and its documented input type (ALPC_WORK_ON_BEHALF_TICKET, a plain {ThreadId, ThreadCreationTimeLow} pair) does not match current kernel behavior: live reversing shows the input is treated as an opaque, PspWorkOnBehalfEncodingKey-encoded value, resolved through the same PspThreadFromTicket path used elsewhere, not a raw struct a caller can construct from known fields.

<img width="802" height="773" alt="image" src="https://github.com/user-attachments/assets/5b2ae106-96b6-49e8-bbcd-6e2b7f0e54a9" />

In IDA :

<img width="814" height="532" alt="image" src="https://github.com/user-attachments/assets/ce629e4e-aa42-4bf4-95f8-b5257f9558dc" />

This single call site does double duty:

The ticket resolves successfully when `PspUpdateContainerImpersonation(CurrentThread, ResolvedThread)` establishes the relationship, and If ticket is `0`, the resolver call is skipped entirely, so `PspUpdateContainerImpersonation(CurrentThread, nullptr)` explicitly clears it.

A thread can only set or clear **its own** `WorkOnBehalfThread`, the handle must be the `NtCurrentThread()` pseudo-handle. No privilege check gates this branch (compared to `ThreadBreakOnTermination`, which explicitly checks `SeDebugPrivilege`).

### `PspUpdateContainerImpersonation`

`PspUpdateContainerImpersonation` gets called in `PsImpersonateContainerOfThread`, and takes 2 parameters. 

```cpp
 PspUpdateContainerImpersonation(
	 (ULONG_PTR)KeGetCurrentThread(), // returns the address of the current thread 
	 PVOID Object // 8 byte address or NULL
);
```

<img width="1154" height="211" alt="image" src="https://github.com/user-attachments/assets/be50f545-7a1b-4455-a9f0-0ad2ebab1cea" />


Looking at the decompiled code of `PspUpdateContainerImpersonation`, we can see that the function does more than just establish a relationship between two threads.

The function starts by reading a QWORD from the first argument:

```cpp
v2 = *(_QWORD *)(BugCheckParameter1 + 1616);
```

Converting 1616 to hexadecimal gives us `0x650`. If we recall the `_ETHREAD` structure that we looked at earlier in WinDbg, we will find the following field:

```text
kd> dt nt!_ETHREAD WorkOnBehalfThread
   +0x650 WorkOnBehalfThread : Ptr64 Void
```

Hence, we can conclude that `v2` holds the pointer to the previously associated WOB thread, if one exists.

Going further into the function, we see a call to `ObfReferenceObjectWithTag`:

```cpp
ObfReferenceObjectWithTag(Object, Tag: 0x746E6F43u);
```

The function acquires a reference to the supplied object using the tag `0x746E6F43`. This tells us that the WOB relationship is not simply an unmanaged pointer between two threads, but rather an association that participates in the Windows kernel's object reference-management mechanism.

Now, one of the most interesting parts of this function is the following:

```cpp
KeAdjustWobPriority(BugCheckParameter1);

KeApplyWobBamQos(
    a1: KeGetCurrentPrcb(),
    a2: BugCheckParameter1,
    a3: Object
);
```

We see two internal kernel routines being called, `KeAdjustWobPriority` and `KeApplyWobBamQos`.

If we recall the `_KTHREAD` structure from earlier, we identified two relevant fields named `WobPriority` and `BamQosLevel`.

```text
kd> dt nt!_KTHREAD WobPriority
   +0x31b WobPriority : Char

kd> dt nt!_KTHREAD BamQosLevel
   +0x204 BamQosLevel : UChar
```

This gives us a better understanding of the purpose of WOB itself. Establishing a WOB relationship is not limited to associating one thread with another, but also involves adjusting scheduling characteristics and Quality of Service (QoS).

The exact scheduling policies implemented by these two routines are outside the scope of this research.

Going further down the function, we also come across a call to:

```cpp
KeSetThreadChargeOnlySchedulingGroup(...)
```

This indicates that WOB also interacts with scheduling-group resource accounting. In other words, the mechanism is concerned not only with how delegated work is scheduled, but also with how its execution is accounted for by the operating system.

Finally, towards the end of the function, we see the following call:

```cpp
EtwTraceThreadWorkOnBehalfUpdate(a1: v2, a2: Object);
```

This is another interesting observation, as it indicates that Windows records changes to Work-On-Behalf relationships through Event Tracing for Windows (ETW).

If we recall correctly, `v2` holds the previous WOB association, whereas `Object` represents the newly supplied object.

The remaining part of the function mainly deals with releasing the previous object's reference and handling internal object lifetime management.

From the analysis above, we can conclude that WOB is more than a mechanism for identifying another thread. It allows Windows to associate delegated work with another thread's execution context while interacting with thread scheduling, BAM QoS, resource accounting and object lifetime management.

It is also important to distinguish what Windows refers to here as container impersonation from conventional access-token impersonation, as the behavior observed throughout this function primarily concerns scheduling and resource attribution.

From the analysis above, we can conclude that establishing a WOB relationship involves more than simply maintaining a pointer to another thread. The mechanism interacts with thread scheduling, BAM QoS, scheduling-group resource accounting, object lifetime management, and ETW instrumentation. This gives us a clearer understanding of the purpose of WOB within the Windows kernel. It is also important to distinguish what Windows refers to here as container impersonation from conventional access-token impersonation, as the behavior observed throughout this function primarily concerns scheduling and resource attribution.
### `PspRevertContainerImpersonation`

Called unconditionally from `PspExitThread` during thread exit. Mirrors the setter: reads `+0x650`, undoes the inherited priority (`KiComputeThreadPriority`/`KiSetPriorityThread`), writes `0` back to `+0x650`, fires the same `ThreadWorkOnBehalfUpdate` ETW event (this time with the _target_ thread's `Cid.UniqueThread`, read from offset `0x510` of the old association), and releases the reference.

<img width="866" height="578" alt="image" src="https://github.com/user-attachments/assets/f8919014-0e5b-47f6-b0cc-32ecab537a75" />

## 0x08. Full lifecycle diagram

The conclusion of the researched life cycle is shown below :

<img width="946" height="765" alt="image" src="https://github.com/user-attachments/assets/66f48e6f-7948-4a61-8458-5bbfa0f8585f" />

