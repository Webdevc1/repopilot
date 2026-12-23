#include <stdlib.h>
#include <string.h>
#include <stdio.h>

void use_after_free(void) {
    char *buf = malloc(64);
    strcpy(buf, "hello");
    free(buf);
    printf("%s\n", buf);  // expect: CWE-416
}

void double_free(int err) {
    char *p = malloc(32);
    if (err) {
        free(p);
    }
    free(p);  // expect: CWE-415
}

static void release(char *p) {
    free(p);
}

void double_free_through_helper(void) {
    char *p = malloc(8);
    free(p);
    release(p);  // expect: CWE-415
}

static void show(char *p) {
    printf("%s\n", p);
}

void use_through_helper(void) {
    char *p = malloc(8);
    p[0] = '\0';
    free(p);
    show(p);  // expect: CWE-416
}

/* safe look-alikes */
void freed_then_reset(void) {
    char *p = malloc(16);
    free(p);
    p = NULL;
    p = malloc(16);
    p[0] = 'a';
    free(p);
}

void free_once_per_branch(int err) {
    char *p = malloc(16);
    if (err) {
        free(p);
        return;
    }
    free(p);
}
