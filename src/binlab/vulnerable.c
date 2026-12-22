/* DELIBERATELY VULNERABLE. Lab use only. Never connect it to a network.
 * Formats a student name for a certificate. Compare with hardened.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char name[32];
    if (argc != 3) return 2;

    strcpy(name, argv[1]);              /* BUG 1  CWE-121: no length check -> stack overflow   */
    printf("Certificate for: ");
    printf(name);                       /* BUG 2  CWE-134: user text used as the format string */

    int copies = atoi(argv[2]);
    int bytes = copies * 4096;          /* BUG 3  CWE-190: large values wrap around            */
    printf("\nBuffer needed: %d bytes\n", bytes);
    return 0;
}
