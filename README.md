# hive: a team of AI agents for your hackathon

You write a goal. A chief agent splits it into tasks, workers write code in parallel, and reviewers try to break each task before it is merged. Everything is in one file, `hive.py`. The shared board lives in your git repository, so there is no server to run.

> Status: new. The pipeline is tested end to end with scripted agents; try it with a small budget first.

## How it works

| Role | Default model | Job |
|---|---|---|
| chief | Claude Opus | plans, unblocks stuck tasks, decides when the goal is met |
| workers | DeepSeek Flash (OpenCode) x3, Claude Sonnet x1 | write the code |
| reviewers x2 | DeepSeek Flash | try to break every task |
| final reviewer | Claude Opus | looks at risky work: login, payments, data, deployment |

What is checked by plain code, not by a model:

- tests pass before review and again before merge;
- new tests must fail when the new code is taken away;
- a rejection needs a command that shows the problem, and hive runs it itself;
- only signed verdicts from reviewers started by the runner can merge a task.

## Quick start

Needs Python 3.8+, git 2.31+, an empty GitHub repository, Claude Code and (for DeepSeek) OpenCode. Download [`hive.py`](hive.py) into your project's repository, then:

```
python3 hive.py init --test "npm test"
python3 hive.py team              # creates hive-team.json: models, budget, time limit
python3 hive.py run --check --as yourname
python3 hive.py run goal.md --as yourname
python3 hive.py board             # in a second terminal: http://localhost:8787
```

Talk to the chief with `python3 hive.py tell "..."`. Teammates join with `python3 hive.py run --workers --as theirname`. `python3 hive.py help` lists every command.

## Read this before you run it

- **This is not a sandbox.** Agents run as your user, and OpenCode allows them almost everything by default. They could push to git directly, edit `hive.py`, or read another process's environment. Use a virtual machine or a separate user with no personal files.
- Never give agents production keys, banking access or your main email.
- `budget_usd` stops new agents from starting; running ones finish. Costs are partly estimated. The real limit is a prepaid balance without auto top-up.
- The test check does not catch a meaningless test for a brand new module, because it fails on import anyway.
- Reviewers make mistakes. Look at the project yourself.

## Tests

```
python3 -m unittest discover -s tests
```

They use a throwaway local repository and script "agents", so no model is called and nothing costs money.

## Credits

The ideas of two cheap reviewers, "no proof, no finding" and checking tests against the old code come from [ostack](https://github.com/omaribrahim6/ostack) by Omar Ibrahim (MIT). Finding statuses, secret blocking, news and scores come from their [Agent Comms](https://github.com/omaribrahim6/agent-comms) (MIT). The code of hive is written separately.
