#include "utils.h"
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <wchar.h>
#include <unistd.h>

void vprint(char *buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsprintf(buf, fmt, ap); // Line 11: HIGH
    va_end(ap);
}

int main() {
    char input[16];
    char buf[8];
    scanf("%s", input);     // Line 17: CRITICAL
    strcpy(buf, input);     // Line 18: HIGH
    strcpy(buf, "hi");      // Line 19: LOW
    strcat(buf, "there");   // Line 20: HIGH
    sprintf(buf, "%s", input); // Line 21: HIGH
    gets(buf);              // Line 22: CRITICAL
    strncpy(buf, input, 10); // Line 23: HIGH
    strncat(buf, input, 12); // Line 24: HIGH
    printf(input);           // Line 25: HIGH
    fscanf(stdin, "%s", buf); // Line 26: CRITICAL
    sscanf(input, "%s", buf); // Line 27: CRITICAL
    bzero(buf, 12);          // Line 28: HIGH
    strtok(buf, " ");        // Line 29: MEDIUM
    snprintf(buf, 8, "%s", input); // Line 30: MEDIUM
    memcpy_s(buf, 6, input, 10);   // Line 31: HIGH
    char *dup = strdup(input);     // Line 32: MEDIUM
    va_list ap;
    va_start(ap, input);
    vfprintf(stdout, input, ap);   // Line 35: HIGH
    va_end(ap);
    vprint(buf, "%s", input);      // Line 38: HIGH
    realpath("/tmp", buf);         // Line 39: HIGH
    strerror(1);                   // Line 40: MEDIUM
    getcwd(buf, 8);                // Line 41: HIGH
    va_start(ap, input);
    vscanf(input, ap);             // Line 44: CRITICAL
    va_end(ap);
    readlink("/tmp", buf, 4);      // Line 47: HIGH
    strcpy_s(buf, 8, input);       // Line 48: HIGH
    strlcpy(buf, input, 6);        // Line 49: MEDIUM
    char *ptr;
    asprintf(&ptr, "%s", input);   // Line 51: MEDIUM
    strcat_s(buf, 8, input);       // Line 52: HIGH
    strncat_s(buf, 8, input, 6);   // Line 53: MEDIUM
    va_start(ap, input);
    vfscanf(stdin, input, ap);     // Line 55: CRITICAL
    va_end(ap);
    getenv("PATH");                // Line 57: MEDIUM
    char *str = input;
    strsep(&str, " ");             // Line 59: MEDIUM
    strtok_r(buf, " ", &str);      // Line 60: MEDIUM
    sscanf_s(input, "%s", buf, 8); // Line 61: HIGH
    wscanf(L"%s", buf);            // Line 62: CRITICAL
    execvp(input, NULL);           // Line 63: HIGH
    system(input);                 // Line 64: HIGH
    popen(input, "r");             // Line 65: HIGH
    sprintf_s(buf, 8, "%s", input); // Line 66: HIGH
    wcscpy((wchar_t*)buf, L"test"); // Line 67: HIGH
    fork();                        // Line 68: MEDIUM
    execl(input, input, NULL);     // Line 69: HIGH
    strdup_s(&ptr, 16, input);     // Line 70: HIGH
    mbstowcs((wchar_t*)buf, input, 8); // Line 71: HIGH
    tmpnam(buf);                   // Line 72: HIGH
    symlink(input, buf);           // Line 73: HIGH
    mktemp(buf);                   // Line 74: HIGH
    realloc(ptr, 32);              // Line 75: MEDIUM
    wcsncat((wchar_t*)buf, L"test", 8); // Line 76: HIGH
    execve(input, NULL, NULL);     // Line 77: HIGH
    chroot(input);                 // Line 78: HIGH
    access(input, F_OK);           // Line 79: HIGH
    strcatn(buf, input, 12);       // Line 80: HIGH
    mkdtemp(buf);                  // Line 81: MEDIUM
    setuid(0);                     // Line 82: HIGH
    unsafe_func(input);            // Line 83
    safe_func(input);              // Line 84
    int fd = open(input, O_RDONLY);        // Line 83: HIGH
    char read_buf[8];
    read(fd, read_buf, 16);                // Line 85: HIGH
    signal(SIGINT, SIG_DFL);               // Line 86: HIGH
    struct passwd *pw = getpwnam(input);   // Line 87: HIGH
    int pipefd[2];
    pipe(pipefd);                          // Line 89: MEDIUM
    char write_buf[8];
    write(fd, write_buf, 16);              // Line 83: HIGH
    struct stat st;
    stat(input, &st);                      // Line 85: HIGH
    struct sigaction sa = {0};
    sigaction(SIGINT, &sa, NULL);          // Line 87: HIGH
    chdir(input);                          // Line 88: HIGH
    uid_t euid = geteuid();                // Line 89: HIGH
    struct msghdr msg = {0};
    recvmsg(fd, &msg, 0);                  // Line 83: HIGH
    pledge(input, NULL);                   // Line 84: HIGH
    setresuid(-1, -1, -1);                 // Line 85: HIGH
    strlcat(buf, input, 12);               // Line 86: HIGH
    close(fd);                             // Line 87: HIGH
    return 0;
}
