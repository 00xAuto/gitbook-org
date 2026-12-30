# DrvChangeDisplaySettingsPreValidate

Final decompilation :

```cpp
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
