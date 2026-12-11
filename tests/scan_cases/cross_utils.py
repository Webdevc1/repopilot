import subprocess


def archive(folder):
    subprocess.call("tar czf backup.tgz " + folder, shell=True)  # expect: CWE-78
