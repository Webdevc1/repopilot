import os
import sys


def main():
    target = sys.argv[1]
    os.system("tar czf backup.tgz " + target)  # expect: CWE-78
    expr = input("expression> ")
    print(eval(expr))  # expect: CWE-95


if __name__ == "__main__":
    main()
