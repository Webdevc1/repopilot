#include <stdlib.h>
#include <stdio.h>

char *make_buffer(void) {
    int n = atoi(getenv("SIZE"));
    return malloc(n);  // expect: CWE-789
}

char *make_checked_buffer(void) {
    int n = atoi(getenv("SIZE"));
    if (n > 0 && n < 4096) {
        return malloc(n);
    }
    return NULL;
}

void fill(void) {
    int count;
    fscanf(stdin, "%d", &count);
    int *items = calloc(count, sizeof(int));  // expect: CWE-789
    free(items);
}
