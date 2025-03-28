// tests/test.c
#include <string.h>
void vuln(char *input) {
    char buf[10];
    strcpy(buf, input);
}
int main() {
    vuln("test");
    return 0;
}
