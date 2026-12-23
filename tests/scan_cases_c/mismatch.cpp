#include <cstdlib>
#include <memory>

void array_with_delete() {
    char *data = new char[100];
    delete data;  // expect: CWE-762
}

void malloc_with_delete() {
    int *n = (int *)malloc(sizeof(int));
    delete n;  // expect: CWE-762
}

void new_with_free() {
    long *v = new long;
    free(v);  // expect: CWE-762
}

static void destroy(char *p) {
    delete p;
}

void mismatch_through_helper() {
    char *buf = new char[10];
    destroy(buf);  // expect: CWE-762
}

/* safe look-alikes */
void matching() {
    char *a = new char[100];
    delete[] a;
    int *b = new int;
    delete b;
    char *c = (char *)malloc(10);
    free(c);
    std::unique_ptr<char[]> d(new char[10]);
}
