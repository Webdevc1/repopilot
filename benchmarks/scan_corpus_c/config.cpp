#include <fstream>
#include <string>

class Config {
 public:
  void SetPath(const char *p) { path_ = p; }
  bool Load() {
    std::ifstream in(path_.c_str());  // expect: CWE-22
    return in.good();
  }
 private:
  std::string path_;
};

int main(int argc, char **argv) {
  Config c;
  c.SetPath(argv[1]);
  return c.Load() ? 0 : 1;
}
