#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

struct header { uint32_t width, height; };

unsigned char *load_pixels(const char *path) {
    FILE *f = fopen(path, "rb");
    struct header h;
    fread(&h, sizeof(h), 1, f);
    size_t n = (size_t)h.width * h.height * 4;
    unsigned char *px = malloc(n);  // expect: CWE-789
    fread(px, 1, n, f);
    fclose(f);
    return px;
}

unsigned char *load_icon(void) {
    unsigned char *px = malloc(32 * 32 * 4);
    return px;
}
