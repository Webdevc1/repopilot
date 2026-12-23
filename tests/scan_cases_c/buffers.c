#include <stdio.h>
#include <string.h>

void copy_args(int argc, char **argv) {
    char dst[16];
    strcpy(dst, argv[1]);  // expect: CWE-120
}

void join(void) {
    char path[32] = "/home/";
    char user[64];
    fgets(user, sizeof(user), stdin);
    strcat(path, user);  // expect: CWE-120
}

void greet(void) {
    char out[32];
    char *who = getenv("USER");
    sprintf(out, "hello %s", who);  // expect: CWE-120
}

void read_word(void) {
    char word[16];
    scanf("%s", word);  // expect: CWE-120
    char line[80];
    gets(line);  // expect: CWE-242
}

/* safe look-alikes */
void copy_safely(int argc, char **argv) {
    char dst[16];
    strncpy(dst, argv[1], sizeof(dst) - 1);
    dst[sizeof(dst) - 1] = '\0';
    char out[32];
    snprintf(out, sizeof(out), "hello %s", argv[1]);
    strcpy(dst, "constant");
    char word[16];
    scanf("%15s", word);
}
