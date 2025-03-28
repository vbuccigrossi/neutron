#include "utils.h"          // Line 1
#include <string.h>         // Line 2
                            // Line 3 (blank)
void unsafe_func(char *buf) { // Line 4
    char local[16];         // Line 5
    memcpy(local, buf, 32); // Line 6: HIGH
}                           // Line 7
                            // Line 8 (blank)
void safe_func(char *buf) { // Line 9
    char local[16];         // Line 10
    memcpy(local, buf, 16); // Line 11: LOW
}                           // Line 12
