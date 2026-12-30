# Summary

* [Home](README.md)

## Windows Internals Research

* [WOB (Work-On-Behalf) Investigation](kernel/wob.md)
* [CFI Mitigations: Can we find valid function calls ?](kernel/cfi.md)
* [CDS Internals: The Display Broker & ChangeDisplaySettings](kernel/cds.md)

## Undocumented Functions/Information

* [NtManageWobTicket](kernel/NtManageWobTicket.md)
* [DrvChangeDisplaySettingsPreValidate](kernel/DrvChangeDisplaySettingsPreValidate.md)
* [xxxUserChangeDisplaySettings](kernel/xxxUserChangeDisplaySettings.md)
* [xxxUserChangeDisplaySettingsInternal](kernel/xxxUserChangeDisplaySettingsInternal.md)
* [NtUserChangeDisplaySettings](kernel/NtUserChangeDisplaySettings.md)
* [CFG Valid functions for 26H2](kernel/builds.md)
  
## Browser Exploitation

* [CVE-2019-0567 Part 1 : Type confusion](browser/cve20190567.md)

## Kernel (In release order)
* [TagWND to EoP : CVE-2021-1732](kernel/tag.md)
* [RTCore64.sys : CVE-2019-16098](kernel/msi.md)
* [FortiShield.sys CVE-2015-5736: Calling User Input](kernel/forti.md)
* [dbutil_2_3.sys CVE-2021-21551: Memmove](kernel/dell.md)
* [HEVD UAF: Windows Pool Exploitation](kernel/hevd-uaf.md)
* [Capcom.sys CVE-2016-7255: SMEP Bypass](kernel/capcom.md)
* [HEVD : Write What Where](kernel/hevd-www.md)
## Heap

* [Trick Or Deal: UAF](usermode/heap/tot-uaf.md)
* [Protostar Heap 0: Heap Buffer Overflow](usermode/heap/proto1.md)

## Stack
* [Vulnserver: TRUN](usermode/stack/vulnserver.md)
