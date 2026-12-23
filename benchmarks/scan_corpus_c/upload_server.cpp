#include <fstream>
#include <string>
#include <sys/socket.h>

std::string read_name(int sock) {
    char buf[256];
    ssize_t n = recv(sock, buf, sizeof(buf) - 1, 0);
    buf[n > 0 ? n : 0] = '\0';
    return std::string(buf);
}

void save_upload(int sock, const std::string &body) {
    std::string name = read_name(sock);
    std::ofstream out(("uploads/" + name).c_str());  // expect: CWE-22
    out << body;
}

void save_upload_checked(int sock, const std::string &body) {
    std::string name = read_name(sock);
    if (name.find("..") != std::string::npos || name.find('/') != std::string::npos) return;
    std::ofstream out(("uploads/" + name).c_str());
    out << body;
}
