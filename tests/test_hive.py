import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HIVE = Path(__file__).resolve().parents[1] / "hive.py"
FAKE = Path(__file__).resolve().parent / "fake_agent.py"
TEST_CMD = '"%s" -B -c "import glob,runpy,sys; sys.path.insert(0,\'.\'); [runpy.run_path(f) for f in glob.glob(\'test_*.py\')]"' % sys.executable


class Repo(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.work = self.tmp / "work"
        self.sh("git", "init", "-q", "--bare", "-b", "main", "origin.git", cwd=self.tmp)
        self.sh("git", "clone", "-q", "origin.git", "work", cwd=self.tmp)
        self.sh("git", "config", "user.name", "tester")
        self.sh("git", "config", "user.email", "tester@localhost")
        shutil.copy(HIVE, self.work / "hive.py")
        (self.work / ".gitignore").write_text("__pycache__/\nhive-team.json\ngoal.md\n")
        self.sh("git", "add", ".gitignore")
        self.sh("git", "commit", "-qm", "start")
        self.sh("git", "push", "-q", "origin", "HEAD:main")
        self.hive("init", "--test", TEST_CMD)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        shutil.rmtree(str(self.work) + "-agents", ignore_errors=True)

    def sh(self, *cmd, cwd=None, env=None, check=True):
        p = subprocess.run(cmd, cwd=str(cwd or self.work), env=dict(os.environ, **(env or {})),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = p.stdout.decode()
        if check and p.returncode:
            raise AssertionError("%s failed:\n%s" % (cmd, out))
        return p.returncode, out

    def hive(self, *args, env=None, ok=True):
        code, out = self.sh(sys.executable, "hive.py", *args, env=env, check=False)
        self.assertEqual(code == 0, ok, "hive %s\n%s" % (" ".join(args), out))
        return out

    def module(self):
        spec = importlib.util.spec_from_file_location("hive_under_test", str(self.work / "hive.py"))
        module = importlib.util.module_from_spec(spec)
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
        return module

    def state(self):
        self.sh("git", "fetch", "-q", "origin", "hive")
        return json.loads(self.sh("git", "show", "FETCH_HEAD:state.json")[1])

    def change(self, function):
        before = os.getcwd()
        os.chdir(str(self.work))
        try:
            self.module().update(function, "test", "test")
        finally:
            os.chdir(before)

    def lead(self):
        self.change(lambda s: s.update(lead={"name": "boss", "id": "x", "seen": time.time()}, need=2))

    def main_files(self):
        self.sh("git", "fetch", "-q", "origin", "main")
        return self.sh("git", "ls-tree", "--name-only", "FETCH_HEAD")[1].split()

    def submit(self, filename="payment.py"):
        self.lead()
        self.hive("add", "pay", "--risky", "--as", "w")
        self.hive("next", "--as", "w")
        (self.work / filename).write_text("VALUE = 1\n")
        self.sh("git", "add", filename)
        self.sh("git", "commit", "-qm", "work")
        self.hive("done", "--as", "w", "--note", "payment code is here", "--checked", "looked at it once",
                  "--no-tests", "only a constant")


class Attacks(Repo):
    def test_author_cannot_approve_under_other_names(self):
        self.submit()
        for name in ("fake1", "fake2"):
            self.hive("approve", "1", "--as", name, ok=False)
        self.hive("approve", "1", "--as", "final", env={"HIVE_FINAL": "1", "HIVE_TICKET": "guess"}, ok=False)
        self.assertEqual(self.state()["tasks"][0]["votes"], {})
        self.assertNotIn("payment.py", self.main_files())

    def test_votes_written_straight_into_the_board_are_not_merged(self):
        self.submit()
        self.change(lambda s: s["tasks"][0].update(
            votes={n: {"ok": True, "text": "", "final": n == "c", "sig": "00"} for n in "abc"}))
        self.hive("merge", "1", "--as", "w", ok=False)
        self.assertNotIn("payment.py", self.main_files())

    def test_reject_needs_a_pass_before_it_runs_anything(self):
        self.submit()
        target = self.tmp / "owned.txt"
        self.hive("reject", "1", "--as", "boss-chief", "--ran", "echo x > %s" % target,
                  "--want", "x", "--why", "y", ok=False)
        self.assertFalse(target.exists())

    def test_chief_cannot_run_project_commands(self):
        for args in (["init", "--test", "echo x"], ["reject", "1", "--ran", "x", "--want", "x", "--why", "x"],
                     ["approve", "1"], ["done", "--note", "x", "--checked", "x"], ["run"], ["board"]):
            self.assertIn("The chief plans", self.hive(*args, env={"HIVE_ROLE": "chief"}, ok=False))
        self.hive("add", "a task", "--as", "boss-chief", env={"HIVE_ROLE": "chief"})

    def test_no_code_goes_to_review_while_somebody_leads(self):
        self.lead()
        self.hive("add", "research", "--as", "w")
        self.hive("next", "--as", "w")
        self.hive("done", "--as", "w", "--no-code", "--note", "nothing was built", "--checked", "nothing was checked")
        self.assertEqual(self.state()["tasks"][0]["status"], "review")

    def test_tests_are_proven_without_a_leader_too(self):
        self.hive("add", "feature", "--as", "w")
        self.hive("next", "--as", "w")
        (self.work / "feature.py").write_text("VALUE = 1\n")
        (self.work / "test_feature.py").write_text("assert True\n")
        self.sh("git", "add", "feature.py", "test_feature.py")
        self.sh("git", "commit", "-qm", "work")
        out = self.hive("done", "--as", "w", "--note", "added a feature", "--checked", "ran its test", ok=False)
        self.assertIn("pass WITHOUT your change", out)
        self.assertNotIn("feature.py", self.main_files())


class Autopilot(Repo):
    def test_fake_team_builds_and_merges_through_review(self):
        agent = {"cmd": [sys.executable, str(FAKE)], "usd_per_run": 0.01}
        team = {"budget_usd": 5, "max_hours": 0.05, "minutes_per_run": 2, "setup": "", "copy": [],
                "chief": agent, "reviewers": dict(agent, count=2), "final_reviewer": dict(agent),
                "workers": [dict(agent, name="fake", count=1, level="any")]}
        (self.work / "hive-team.json").write_text(json.dumps(team))
        (self.work / "goal.md").write_text("two small files")
        code, out = self.sh(sys.executable, "hive.py", "run", "goal.md", "--as", "boss",
                            env={"HIVE_WAIT_SCALE": "0.02"}, check=False)
        self.assertIn("Finished: both files exist", out)
        self.assertEqual(code, 0, out)
        self.assertTrue({"hello.py", "payment.py"} <= set(self.main_files()), out)
        payment = [t for t in self.state()["tasks"] if t["title"] == "payment page"][0]
        self.assertEqual(sum(v["final"] for v in payment["votes"].values()), 1, "risky work needs the final reviewer")


if __name__ == "__main__":
    unittest.main()
