import os
import sys

target = sys.argv[1]
os.system("rm -rf /tmp/" + target)  # expect: CWE-78

answer = input("Command? ")
exec(answer)  # expect: CWE-95
