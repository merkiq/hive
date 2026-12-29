"""Stands in for an AI model: reads the prompt, acts through hive.py like an agent would."""
import os
import re
import subprocess
import sys

prompt = sys.stdin.read()


def hive(*args):
    p = subprocess.run([sys.executable, "hive.py", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(p.stdout.decode(), flush=True)
    return p.returncode


def git(*args):
    subprocess.run(["git", "-c", "user.name=fake", "-c", "user.email=fake@localhost", *args], check=True)


if "You are the chief" in prompt:
    if "The board is empty" in prompt:
        hive("add", "write the file", "--desc", "create hello.py")
        hive("add", "payment page", "--desc", "create payment.py")
    elif "Every task is done" in prompt:
        hive("finish", "--note", "both files exist")
elif "You are a reviewer" in prompt:
    hive("approve", re.search(r"hive\.py approve (\d+)", prompt)[1])
else:
    name = "payment" if "payment page" in prompt else "hello"
    with open(name + ".py", "w") as f:
        f.write("VALUE = 1\n")
    with open("test_" + name + ".py", "w") as f:
        f.write("from %s import VALUE\nassert VALUE == 1\n" % name)
    git("add", name + ".py", "test_" + name + ".py")
    git("commit", "-qm", "add " + name)
    hive("done", "--note", "added the %s module" % name, "--checked", "ran its test file")
