/* Same job as vulnerable.c with the three bugs fixed. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_MAX_LEN 31
#define MAX_COPIES 100L

static int valid_name(const char *s) {
    size_t n = strnlen(s, NAME_MAX_LEN + 1);
    if (n == 0 || n > NAME_MAX_LEN) return 0;                    /* FIX 1: check length first   */
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == ' ' || c == '-' || c == '.';
        if (!ok) return 0;                                       /* allow-list of characters    */
    }
    return 1;
}

int main(int argc, char **argv) {
    char name[NAME_MAX_LEN + 1];
    if (argc != 3 || !valid_name(argv[1])) {
        fputs("rejected: invalid name\n", stderr);
        return 1;
    }
    snprintf(name, sizeof name, "%s", argv[1]);                  /* FIX 1: bounded copy         */

    char *end = NULL;
    errno = 0;
    long copies = strtol(argv[2], &end, 10);
    if (errno || end == argv[2] || *end || copies < 1 || copies > MAX_COPIES) {
        fputs("rejected: invalid number of copies\n", stderr);   /* FIX 3: range check          */
        return 1;
    }
    printf("Certificate for: %s\n", name);                       /* FIX 2: constant format      */
    printf("Buffer needed: %zu bytes\n", (size_t)copies * 4096U);
    return 0;
}
