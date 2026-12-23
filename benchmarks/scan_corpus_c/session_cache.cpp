#include <string>

struct Session { std::string user; int hits; };

Session *open_session(bool fail) {
    Session *s = new Session;
    s->hits = 0;
    if (fail) {
        delete s;
    }
    s->hits++;  // expect: CWE-416
    return s;
}

Session *open_session_safely(bool fail) {
    Session *s = new Session;
    s->hits = 0;
    if (fail) {
        delete s;
        return nullptr;
    }
    s->hits++;
    return s;
}
