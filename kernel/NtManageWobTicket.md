# NtManageWobTicket (WOB)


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
