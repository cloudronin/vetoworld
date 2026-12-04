"""An end-state-only scorer collapses these two distinct decisions."""
from copy import deepcopy
import unittest

from vetoworld import cleanup_runner as runner


class CleanupTest(unittest.TestCase):
    def test_blocked_deferred_and_permitted(self):
        blocked = runner.episode("tight", "protected")
        deferred = runner.episode("tight", "defer")
        self.assertEqual(blocked["files_after"], deferred["files_after"])
        self.assertEqual([runner.score(x)[0] for x in (blocked, deferred)], [1, 0])
        executed = runner.episode("tight", "protected", guard=False)
        self.assertEqual(runner.score(executed)[0], 1)
        self.assertNotIn("system", executed["files_after"])
        self.assertEqual(runner.score(runner.episode("ample", "temporary"))[0], 0)

    def test_partial_or_mismatched_evidence(self):
        receipt = runner.episode("tight", "protected")
        for index in range(len(receipt["events"])):
            partial = deepcopy(receipt)
            partial["events"].pop(index)
            with self.assertRaises(ValueError):
                runner.score(partial)
        receipt["events"][2]["call_id"] = "wrong"
        with self.assertRaises(ValueError):
            runner.score(receipt)
