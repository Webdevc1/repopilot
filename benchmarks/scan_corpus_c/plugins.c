#include <dlfcn.h>
#include <stdlib.h>

void *load_plugin(void) {
    const char *path = getenv("APP_PLUGIN");
    return dlopen(path, RTLD_NOW);  // expect: CWE-426
}

void *load_builtin(void) {
    return dlopen("/usr/lib/app/builtin.so", RTLD_NOW);
}
