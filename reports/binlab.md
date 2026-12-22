# Memory safety lab

Compiled and run with gcc on Linux. Same input to both programs.

| Input | Vulnerable program | Hardened program |
|---|---|---|
| Normal name | Certificate for: Amtul Momin / Buffer needed: 8192 bytes | Certificate for: Amtul Momin / Buffer needed: 8192 bytes |
| Too long name (CWE-121) | CRASHED (signal 11) | rejected: invalid name |
| Format characters in name (CWE-134) | Certificate for: 0.0.0 / Buffer needed: 4096 bytes | rejected: invalid name |
| Huge number (CWE-190) | Certificate for: Amtul / Buffer needed: -1837367296 bytes | rejected: invalid number of copies |

```
AddressSanitizer on vulnerable.c:
==2872==ERROR: AddressSanitizer: stack-buffer-overflow
SUMMARY: AddressSanitizer: stack-buffer-overflow in strcpy
runtime error: signed integer overflow: 600000 * 4096 cannot be represented in type 'int'
```
