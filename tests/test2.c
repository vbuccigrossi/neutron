#include <stdio.h>
#include <string.h>

void vuln2(char *input) {
    char buf[32];
    sprintf(buf, "%s", input);        // Line 6: Unsafe
    if (strlen(input) < 32) {         // Line 7: Check
        strcat(buf, "extra");         // Line 8: Safe-ish
    }
    strncpy(buf, input, 64);          // Line 10: Unsafe (overflow)
    scanf("%s", buf);                // Line 11: Unsafe
    fscanf(stdin, "%32s", buf);      // Line 12: Safe (width specifier)
    memcpy(buf, input, 32);          // Line 13: Safe (matches buf size)
    memcpy(buf, input, 64);          // Line 14: Unsafe (overflow)
}

int main() {
    vuln2("test");
    return 0;
}
