#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <libgen.h>

void open_report(const char *name) {
    FILE *f = fopen(name, "r");  // expect: CWE-22
    if (f) fclose(f);
}

void reports() {
    std::string name;
    std::getline(std::cin, name);
    std::ifstream in(name.c_str());  // expect: CWE-22
    std::ofstream out;
    out.open(name.c_str());  // expect: CWE-22
    char *env = getenv("REPORT");
    open_report(env);
}

/* safe look-alikes */
void reports_safely() {
    std::string name;
    std::getline(std::cin, name);
    std::ifstream fixed("config.ini");
    char copy[256];
    snprintf(copy, sizeof(copy), "%s", name.c_str());
    FILE *f = fopen(basename(copy), "r");
    if (f) fclose(f);
}
