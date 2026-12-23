#include <cstdlib>
#include <string>

class Job {
 public:
  explicit Job(char *command) { cmd_ = command; }
  ~Job() { system(cmd_); }  // expect: CWE-78
 private:
  char *cmd_;
};

class Logger {
 public:
  void SetPrefix(const char *p) { prefix_ = p; }
  void Write() { printf(prefix_); }  // expect: CWE-134
 private:
  const char *prefix_;
};

void schedule() {
  char *cmd = getenv("JOB");
  Job job(cmd);
  Logger log;
  log.SetPrefix(getenv("PREFIX"));
  log.Write();
}

/* safe look-alike: the member only ever holds a constant */
class Fixed {
 public:
  Fixed() { cmd_ = "uptime"; }
  void Run() { system(cmd_); }
 private:
  const char *cmd_;
};
