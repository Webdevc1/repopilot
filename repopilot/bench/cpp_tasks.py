"""C++ benchmark tasks: the same shape as the Python ones (an issue, hidden tests, a reference fix).

Every task carries `run_tests.py`, which finds a compiler ($CXX, g++, clang++ or MSVC's cl),
builds each tests/test_*.cpp together with src/*.cpp and runs it, so `python run_tests.py`
works on Linux, macOS and Windows alike. Tests use a five-line header, tests/check.h, instead
of a test framework.
"""
import shutil

from .tasks import Task

RUNNER = r'''"""Build and run every tests/test_*.cpp with the sources in src/. Exit code 0 if all pass."""
import glob
import os
import shutil
import subprocess
import sys
import tempfile


def compiler(build):
    for c in (os.environ.get("CXX"), "g++", "clang++", "c++"):
        if c and shutil.which(c):
            return [c, "-std=c++17", "-O0", "-g", "-Isrc", "-Itests"], lambda exe: ["-o", exe]
    if shutil.which("cl"):
        return (["cl", "/nologo", "/EHsc", "/std:c++17", "/Isrc", "/Itests", "/Fo" + build + os.sep],
                lambda exe: ["/Fe" + exe])
    sys.exit("no C++ compiler found: install g++ or clang++, or run from a Visual Studio developer prompt")


def main():
    build = tempfile.mkdtemp(prefix="build-")
    cmd, output = compiler(build)
    sources = sorted(glob.glob("src/*.cpp"))
    tests = sorted(glob.glob("tests/test_*.cpp"))
    failed = 0
    for t in tests:
        exe = os.path.join(build, os.path.basename(t)[:-4] + (".exe" if os.name == "nt" else ""))
        r = subprocess.run(cmd + sources + [t] + output(exe), capture_output=True, text=True)
        if r.returncode != 0:
            print(f"BUILD FAILED {t}\n{r.stdout}{r.stderr}")
            failed += 1
            continue
        try:
            r = subprocess.run([exe], capture_output=True, text=True, timeout=30)
            print(r.stdout + r.stderr, end="")
            ok = r.returncode == 0
        except subprocess.TimeoutExpired:
            ok = False
            print(f"{t}: timed out")
        print(f"{'PASS' if ok else 'FAIL'} {t}")
        failed += not ok
    shutil.rmtree(build, ignore_errors=True)
    sys.exit(1 if failed or not tests else 0)


main()
'''

CHECK_H = r'''#pragma once
#include <cstdio>
static int check_failures = 0;
#define CHECK(cond) do { if (!(cond)) { std::printf("%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); ++check_failures; } } while (0)
#define CHECK_DONE() return check_failures ? 1 : 0
'''


def has_compiler() -> bool:
    return any(shutil.which(c) for c in ("g++", "clang++", "c++", "cl"))


def _t(id, issue, files, hidden, solution):
    base = {"run_tests.py": RUNNER, "tests/check.h": CHECK_H}
    return Task(id, issue, "python run_tests.py", hidden, {**base, **files}, None, solution)


RING_H = '''#pragma once
#include <cstddef>
#include <vector>

// A fixed-size buffer of the most recent values.
class RingBuffer {
 public:
  explicit RingBuffer(size_t capacity);
  // Adds a value; when the buffer is full, the oldest value is dropped.
  void push(int value);
  // The values, oldest first.
  std::vector<int> items() const;
  size_t size() const { return size_; }

 private:
  std::vector<int> data_;
  size_t head_ = 0;  // index of the oldest value
  size_t size_ = 0;
};
'''
RING_BUGGY = '''#include "ring_buffer.h"

RingBuffer::RingBuffer(size_t capacity) : data_(capacity) {}

void RingBuffer::push(int value) {
  size_t tail = (head_ + size_) % data_.size();
  data_[tail] = value;
  if (size_ < data_.size()) {
    ++size_;
  }
}

std::vector<int> RingBuffer::items() const {
  std::vector<int> out;
  for (size_t i = 0; i < size_; ++i) {
    out.push_back(data_[(head_ + i) % data_.size()]);
  }
  return out;
}
'''
RING_FIXED = RING_BUGGY.replace('''  if (size_ < data_.size()) {
    ++size_;
  }''', '''  if (size_ < data_.size()) {
    ++size_;
  } else {
    head_ = (head_ + 1) % data_.size();
  }''')

STATS_H = '''#pragma once
#include <vector>

// The mean of the values, rounded toward zero; 0 for an empty vector.
long long average(const std::vector<int>& values);
'''
STATS_BUGGY = '''#include "stats.h"

long long average(const std::vector<int>& values) {
  if (values.empty()) {
    return 0;
  }
  int sum = 0;
  for (int v : values) {
    sum += v;
  }
  return sum / static_cast<int>(values.size());
}
'''
STATS_FIXED = STATS_BUGGY.replace("  int sum = 0;", "  long long sum = 0;").replace(
    "  return sum / static_cast<int>(values.size());", "  return sum / static_cast<long long>(values.size());")

SPLIT_H = '''#pragma once
#include <string>
#include <vector>

// Splits text at every separator, keeping empty fields: split("a,,b", ',') is {"a", "", "b"}.
std::vector<std::string> split(const std::string& text, char sep);
'''
SPLIT_BUGGY = '''#include "split.h"

std::vector<std::string> split(const std::string& text, char sep) {
  std::vector<std::string> out;
  std::string field;
  for (char c : text) {
    if (c == sep) {
      if (!field.empty()) {
        out.push_back(field);
      }
      field.clear();
    } else {
      field += c;
    }
  }
  if (!field.empty()) {
    out.push_back(field);
  }
  return out;
}
'''
SPLIT_FIXED = '''#include "split.h"

std::vector<std::string> split(const std::string& text, char sep) {
  std::vector<std::string> out;
  std::string field;
  for (char c : text) {
    if (c == sep) {
      out.push_back(field);
      field.clear();
    } else {
      field += c;
    }
  }
  out.push_back(field);
  return out;
}
'''

LRU_H = '''#pragma once
#include <cstddef>
#include <list>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>

// Keeps the most recently used values; the least recently used one goes first.
class LRUCache {
 public:
  explicit LRUCache(size_t capacity) : capacity_(capacity) {}
  std::optional<int> get(const std::string& key);
  void put(const std::string& key, int value);

 private:
  using Item = std::pair<std::string, int>;
  size_t capacity_;
  std::list<Item> items_;  // most recently used first
  std::unordered_map<std::string, std::list<Item>::iterator> index_;
};
'''
LRU_BUGGY = '''#include "lru.h"

std::optional<int> LRUCache::get(const std::string& key) {
  auto it = index_.find(key);
  if (it == index_.end()) {
    return std::nullopt;
  }
  return it->second->second;
}

void LRUCache::put(const std::string& key, int value) {
  auto it = index_.find(key);
  if (it != index_.end()) {
    it->second->second = value;
    items_.splice(items_.begin(), items_, it->second);
    return;
  }
  items_.emplace_front(key, value);
  index_[key] = items_.begin();
  if (items_.size() > capacity_) {
    index_.erase(items_.back().first);
    items_.pop_back();
  }
}
'''
LRU_FIXED = LRU_BUGGY.replace('''    return std::nullopt;
  }
  return it->second->second;''', '''    return std::nullopt;
  }
  items_.splice(items_.begin(), items_, it->second);
  return it->second->second;''')

UTF8_H = '''#pragma once
#include <cstddef>
#include <string>

// The number of characters (Unicode code points) in a UTF-8 string: "h\\xc3\\xa9llo" is 5.
size_t utf8_length(const std::string& s);
// At most n characters, never cutting a character in half.
std::string utf8_truncate(const std::string& s, size_t n);
'''
UTF8_BUGGY = '''#include "utf8.h"

size_t utf8_length(const std::string& s) {
  return s.size();
}

std::string utf8_truncate(const std::string& s, size_t n) {
  return s.substr(0, n);
}
'''
UTF8_FIXED = '''#include "utf8.h"

static bool continuation(char c) {
  return (static_cast<unsigned char>(c) & 0xC0) == 0x80;
}

size_t utf8_length(const std::string& s) {
  size_t n = 0;
  for (char c : s) {
    n += !continuation(c);
  }
  return n;
}

std::string utf8_truncate(const std::string& s, size_t n) {
  size_t chars = 0, i = 0;
  for (; i < s.size(); ++i) {
    if (!continuation(s[i])) {
      if (chars == n) {
        break;
      }
      ++chars;
    }
  }
  return s.substr(0, i);
}
'''

MATRIX_H = '''#pragma once
#include <vector>

using Matrix = std::vector<std::vector<double>>;

// a is n x m and b is m x p; the product is n x p.
Matrix multiply(const Matrix& a, const Matrix& b);
'''
MATRIX_BUGGY = '''#include "matrix.h"

Matrix multiply(const Matrix& a, const Matrix& b) {
  size_t n = a.size(), m = b.size(), p = b.empty() ? 0 : b[0].size();
  Matrix c(n, std::vector<double>(p, 0.0));
  for (size_t i = 0; i < n; ++i) {
    for (size_t j = 0; j < p; ++j) {
      for (size_t k = 0; k < m; ++k) {
        c[i][j] += a[i][k] * b[j][k];
      }
    }
  }
  return c;
}
'''
MATRIX_FIXED = MATRIX_BUGGY.replace("a[i][k] * b[j][k]", "a[i][k] * b[k][j]")

TRIM_H = '''#pragma once
#include <string>

// Removes leading and trailing spaces, tabs and newlines.
std::string trim(const std::string& s);
'''
TRIM_BUGGY = '''#include "strutil.h"

static const char* const kSpace = " \\t\\n";

std::string trim(const std::string& s) {
  size_t start = s.find_first_not_of(kSpace);
  size_t end = s.find_last_not_of(kSpace);
  return s.substr(start, end - start + 1);
}
'''
TRIM_FIXED = '''#include "strutil.h"

static const char* const kSpace = " \\t\\n";

std::string trim(const std::string& s) {
  size_t start = s.find_first_not_of(kSpace);
  if (start == std::string::npos) {
    return "";
  }
  size_t end = s.find_last_not_of(kSpace);
  return s.substr(start, end - start + 1);
}
'''

ACCOUNT_H = '''#pragma once

// Money is kept in cents.
class Account {
 public:
  explicit Account(long long cents = 0) : balance_(cents) {}
  long long balance() const { return balance_; }
  void deposit(long long cents);
  // Takes money out. Returns false, and changes nothing, if there isn't enough.
  bool withdraw(long long cents);

 private:
  long long balance_;
};
'''
ACCOUNT_BUGGY = '''#include "account.h"

void Account::deposit(long long cents) {
  balance_ += cents;
}

bool Account::withdraw(long long cents) {
  balance_ -= cents;
  return true;
}
'''
ACCOUNT_FIXED = ACCOUNT_BUGGY.replace('''bool Account::withdraw(long long cents) {
  balance_ -= cents;
  return true;
}''', '''bool Account::withdraw(long long cents) {
  if (cents > balance_) {
    return false;
  }
  balance_ -= cents;
  return true;
}''')
BANK_H = '''#pragma once
#include "account.h"

// Moves money between accounts. Returns false, and changes nothing, if the amount isn't positive
// or `from` can't pay it.
bool transfer(Account& from, Account& to, long long cents);
'''
BANK_BUGGY = '''#include "bank.h"

bool transfer(Account& from, Account& to, long long cents) {
  to.deposit(cents);
  return from.withdraw(cents);
}
'''
BANK_FIXED = '''#include "bank.h"

bool transfer(Account& from, Account& to, long long cents) {
  if (cents <= 0 || !from.withdraw(cents)) {
    return false;
  }
  to.deposit(cents);
  return true;
}
'''


def _test(includes, body):
    inc = "".join(f'#include "{h}"\n' for h in includes)
    return f'{inc}#include "check.h"\n\nint main() {{\n{body}  CHECK_DONE();\n}}\n'


CPP_TASKS = [
    _t("cpp-ring-buffer-full",
       "RingBuffer keeps the wrong values once it is full: with capacity 3, pushing 1, 2, 3, 4 should leave "
       "2, 3, 4 (oldest first), but items() returns 4, 2, 3.",
       {"src/ring_buffer.h": RING_H, "src/ring_buffer.cpp": RING_BUGGY,
        "tests/test_ring_buffer.cpp": _test(["ring_buffer.h"],
            "  RingBuffer r(3);\n  r.push(1);\n  r.push(2);\n  CHECK(r.items() == std::vector<int>({1, 2}));\n")},
       {"tests/test_ring_buffer_hidden.cpp": _test(["ring_buffer.h"],
            "  RingBuffer r(3);\n  for (int i = 1; i <= 4; ++i) r.push(i);\n  CHECK(r.items() == std::vector<int>({2, 3, 4}));\n"
            "  for (int i = 5; i <= 9; ++i) r.push(i);\n  CHECK(r.items() == std::vector<int>({7, 8, 9}));\n"
            "  CHECK(r.size() == 3);\n  RingBuffer one(1);\n  one.push(5);\n  one.push(6);\n"
            "  CHECK(one.items() == std::vector<int>({6}));\n")},
       {"src/ring_buffer.cpp": RING_FIXED}),

    _t("cpp-average-overflow",
       "average({2000000000, 2000000000}) returns a negative number; it should be 2000000000. Large inputs "
       "must not overflow.",
       {"src/stats.h": STATS_H, "src/stats.cpp": STATS_BUGGY,
        "tests/test_stats.cpp": _test(["stats.h"], "  CHECK(average({1, 2, 3}) == 2);\n  CHECK(average({}) == 0);\n")},
       {"tests/test_stats_hidden.cpp": _test(["stats.h"],
            "  CHECK(average({2000000000, 2000000000}) == 2000000000LL);\n"
            "  CHECK(average({2147483647, 2147483647, 2147483647}) == 2147483647LL);\n"
            "  CHECK(average({-2000000000, -2000000000}) == -2000000000LL);\n  CHECK(average({7, 8}) == 7);\n")},
       {"src/stats.cpp": STATS_FIXED}),

    _t("cpp-split-empty-fields",
       "split(\"a,,b\", ',') returns {\"a\", \"b\"} and split(\"a,\", ',') returns {\"a\"}. Empty fields must be "
       "kept: {\"a\", \"\", \"b\"} and {\"a\", \"\"}. split(\"\", ',') should be {\"\"}.",
       {"src/split.h": SPLIT_H, "src/split.cpp": SPLIT_BUGGY,
        "tests/test_split.cpp": _test(["split.h"],
            "  CHECK(split(\"a,b,c\", ',') == std::vector<std::string>({\"a\", \"b\", \"c\"}));\n")},
       {"tests/test_split_hidden.cpp": _test(["split.h"],
            "  using V = std::vector<std::string>;\n  CHECK(split(\"a,,b\", ',') == V({\"a\", \"\", \"b\"}));\n"
            "  CHECK(split(\"a,\", ',') == V({\"a\", \"\"}));\n  CHECK(split(\",a\", ',') == V({\"\", \"a\"}));\n"
            "  CHECK(split(\"\", ',') == V({\"\"}));\n  CHECK(split(\"x;y\", ';') == V({\"x\", \"y\"}));\n")},
       {"src/split.cpp": SPLIT_FIXED}),

    _t("cpp-lru-recency",
       "LRUCache evicts the wrong key: after cache.get(\"a\"), \"a\" should be the most recently used, but it "
       "is still evicted first when the cache is full.",
       {"src/lru.h": LRU_H, "src/lru.cpp": LRU_BUGGY,
        "tests/test_lru.cpp": _test(["lru.h"],
            "  LRUCache c(2);\n  c.put(\"a\", 1);\n  CHECK(c.get(\"a\") == 1);\n  CHECK(!c.get(\"zz\"));\n")},
       {"tests/test_lru_hidden.cpp": _test(["lru.h"],
            "  LRUCache c(2);\n  c.put(\"a\", 1);\n  c.put(\"b\", 2);\n  CHECK(c.get(\"a\") == 1);\n  c.put(\"c\", 3);\n"
            "  CHECK(!c.get(\"b\"));\n  CHECK(c.get(\"a\") == 1);\n  CHECK(c.get(\"c\") == 3);\n"
            "  LRUCache d(2);\n  d.put(\"a\", 1);\n  d.put(\"b\", 2);\n  d.put(\"a\", 10);\n  d.put(\"c\", 3);\n"
            "  CHECK(d.get(\"a\") == 10);\n  CHECK(!d.get(\"b\"));\n")},
       {"src/lru.cpp": LRU_FIXED}),

    _t("cpp-utf8-length",
       "utf8_length(\"h\\xc3\\xa9llo\") (\"héllo\") returns 6 instead of 5, and utf8_truncate(\"h\\xc3\\xa9llo\", 2) "
       "cuts the é in half. Both should count characters, not bytes.",
       {"src/utf8.h": UTF8_H, "src/utf8.cpp": UTF8_BUGGY,
        "tests/test_utf8.cpp": _test(["utf8.h"],
            "  CHECK(utf8_length(\"hello\") == 5);\n  CHECK(utf8_truncate(\"hello\", 3) == \"hel\");\n")},
       {"tests/test_utf8_hidden.cpp": _test(["utf8.h"],
            "  CHECK(utf8_length(\"h\\xc3\\xa9llo\") == 5);\n  CHECK(utf8_length(\"\\xe2\\x82\\xac\\xf0\\x9f\\x98\\x80\") == 2);\n"
            "  CHECK(utf8_truncate(\"h\\xc3\\xa9llo\", 2) == \"h\\xc3\\xa9\");\n  CHECK(utf8_truncate(\"ab\", 5) == \"ab\");\n"
            "  CHECK(utf8_truncate(\"\\xe2\\x82\\xac\\xe2\\x82\\xac\", 1) == \"\\xe2\\x82\\xac\");\n")},
       {"src/utf8.cpp": UTF8_FIXED}),

    _t("cpp-matrix-multiply",
       "multiply() gives wrong results: [[1, 2], [3, 4]] times [[5, 6], [7, 8]] should be [[19, 22], [43, 50]], "
       "and multiplying a 2x3 matrix by a 3x2 one misbehaves.",
       {"src/matrix.h": MATRIX_H, "src/matrix.cpp": MATRIX_BUGGY,
        "tests/test_matrix.cpp": _test(["matrix.h"],
            "  Matrix id = {{1, 0}, {0, 1}};\n  CHECK(multiply(id, id) == id);\n")},
       {"tests/test_matrix_hidden.cpp": _test(["matrix.h"],
            "  CHECK(multiply({{1, 2}, {3, 4}}, {{5, 6}, {7, 8}}) == Matrix({{19, 22}, {43, 50}}));\n"
            "  CHECK(multiply({{1, 2, 3}, {4, 5, 6}}, {{7, 8}, {9, 10}, {11, 12}}) == Matrix({{58, 64}, {139, 154}}));\n")},
       {"src/matrix.cpp": MATRIX_FIXED}),

    _t("cpp-trim-all-spaces",
       "trim() crashes (std::out_of_range) on an empty string or a string of only spaces; both should return "
       "an empty string.",
       {"src/strutil.h": TRIM_H, "src/strutil.cpp": TRIM_BUGGY,
        "tests/test_trim.cpp": _test(["strutil.h"], "  CHECK(trim(\"  hi  \") == \"hi\");\n  CHECK(trim(\"x\") == \"x\");\n")},
       {"tests/test_trim_hidden.cpp": _test(["strutil.h"],
            "  CHECK(trim(\"\") == \"\");\n  CHECK(trim(\"   \") == \"\");\n  CHECK(trim(\"\\t\\n a b \\n\") == \"a b\");\n"
            "  CHECK(trim(\"a \") == \"a\");\n")},
       {"src/strutil.cpp": TRIM_FIXED}),

    _t("cpp-bank-transfer-cross-file",
       "transfer() lets accounts go negative: moving 500 from an account holding 100 succeeds and leaves it at "
       "-400. It should fail and leave both balances unchanged. Zero or negative amounts should fail too.",
       {"src/account.h": ACCOUNT_H, "src/account.cpp": ACCOUNT_BUGGY, "src/bank.h": BANK_H, "src/bank.cpp": BANK_BUGGY,
        "tests/test_bank.cpp": _test(["bank.h"],
            "  Account a(1000), b(0);\n  CHECK(transfer(a, b, 300));\n  CHECK(a.balance() == 700 && b.balance() == 300);\n")},
       {"tests/test_bank_hidden.cpp": _test(["bank.h"],
            "  Account a(100), b(50);\n  CHECK(!transfer(a, b, 500));\n  CHECK(a.balance() == 100 && b.balance() == 50);\n"
            "  CHECK(!transfer(a, b, 0));\n  CHECK(!transfer(a, b, -5));\n  CHECK(a.balance() == 100 && b.balance() == 50);\n"
            "  CHECK(transfer(a, b, 100));\n  CHECK(a.balance() == 0 && b.balance() == 150);\n"
            "  Account c(10);\n  CHECK(!c.withdraw(11));\n  CHECK(c.balance() == 10);\n")},
       {"src/account.cpp": ACCOUNT_FIXED, "src/bank.cpp": BANK_FIXED}),
]
