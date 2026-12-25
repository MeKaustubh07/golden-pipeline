import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
from approval import second_approvers  # noqa: E402
from evidence import build  # noqa: E402

ENV = {
    "GITHUB_REPOSITORY": "o/app", "GITHUB_SHA": "c" * 40, "GITHUB_REF": "refs/heads/main",
    "GITHUB_EVENT_NAME": "push", "GITHUB_ACTOR": "dev", "GITHUB_SERVER_URL": "https://github.com",
    "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "2",
    "PIPELINE_REPOSITORY": "o/pipeline", "PIPELINE_SHA": "d" * 40,
}


def approval(login, state="approved", environment="production", kind="User"):
    return {"state": state, "environments": [{"name": environment}], "user": {"login": login, "type": kind}}


class Evidence(unittest.TestCase):
    def make(self, checks, files=()):
        with TemporaryDirectory() as folder:
            for name, text in files:
                (Path(folder) / name).write_text(text)
            return build(checks, Path(folder), ENV, datetime(2026, 1, 2, tzinfo=UTC))

    def test_records_the_run_and_the_hash_of_each_report(self):
        record = self.make({"tests": "success"}, [("a.json", "{}")])
        self.assertTrue(record["passed"])
        self.assertEqual(record["pipeline"]["commit"], "d" * 40)
        self.assertEqual(
            record["reports"],
            {"a.json": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},
        )

    def test_a_failed_check_is_recorded_as_a_failed_run(self):
        self.assertFalse(self.make({"tests": "success", "policy": "failure"})["passed"])
        self.assertFalse(self.make({"tests": "success", "policy": "cancelled"})["passed"])

    def test_skipped_is_listed_and_never_counts_as_a_pass(self):
        record = self.make({"tests": "success", "policy": "skipped"})
        self.assertEqual((record["passed"], record["not_run"]), (True, ["policy"]))
        self.assertFalse(self.make({"tests": "skipped"})["passed"])

    def test_nonsense_is_refused(self):
        for checks in ({}, {"tests": ""}, {"tests": "ok"}):
            with self.assertRaises(ValueError):
                self.make(checks)


class Approval(unittest.TestCase):
    def who(self, *approvals, actors=("dev", "dev")):
        return second_approvers(list(approvals), "production", set(actors))

    def test_someone_else_approved(self):
        self.assertEqual(self.who(approval("dev"), approval("Reviewer")), ["Reviewer"])

    def test_approving_your_own_change_does_not_count(self):
        self.assertEqual(self.who(approval("dev")), [])
        self.assertEqual(self.who(approval("DEV")), [])  # account names ignore case
        # one person wrote it, another started the run: neither may be the approver
        self.assertEqual(self.who(approval("dev"), approval("ops"), actors=("dev", "ops")), [])

    def test_rejections_bots_and_other_environments_do_not_count(self):
        self.assertEqual(
            self.who(
                approval("a", state="rejected"), approval("b", kind="Bot"),
                approval("c", environment="staging"),
            ),
            [],
        )
        self.assertEqual(self.who(), [])


if __name__ == "__main__":
    unittest.main()
