#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>

void run_tool(const char *user_file) {
    const char *args[] = {"/usr/bin/wc", "-l", user_file, nullptr};
    execv("/usr/bin/wc", const_cast<char *const *>(args));
}

void greet(const char *name) {
    printf("hello, %s\n", name);
    char buf[32];
    snprintf(buf, sizeof(buf), "%s", name);
    std::string s = name;
    std::vector<char> copy(s.begin(), s.end());
}

int parse_port(const char *text) {
    int port = atoi(text);
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "ss -ltn sport = :%d", port);
    return system(cmd);
}

void owned() {
    auto p = std::make_unique<char[]>(64);
    std::strncpy(p.get(), "fixed", 63);
    char *raw = static_cast<char *>(malloc(16));
    free(raw);
    raw = nullptr;
}
