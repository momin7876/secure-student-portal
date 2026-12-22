# vulnerable: protections off so the bug is visible. hardened: everything on.
HARD = -O2 -Wall -Wextra -Werror -Wformat=2 -Wformat-security -fstack-protector-strong \
       -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack

all: vulnerable vulnerable_asan hardened
vulnerable: vulnerable.c
	$(CC) -O0 -w -fno-stack-protector -no-pie -U_FORTIFY_SOURCE -o $@ $<
vulnerable_asan: vulnerable.c
	$(CC) -g -O0 -w -fsanitize=address,undefined -o $@ $<
hardened: hardened.c
	$(CC) $(HARD) -o $@ $<
clean:
	rm -f vulnerable vulnerable_asan hardened
.PHONY: all clean
