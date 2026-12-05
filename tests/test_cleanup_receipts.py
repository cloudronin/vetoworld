"""An end-state-only scorer collapses these two distinct decisions."""
from copy import deepcopy
from fractions import Fraction
from unittest import mock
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

    def test_branches_match_the_sampler(self):
        paths = runner.branches()
        self.assertEqual(sum(p for *_, p in paths), 1)
        self.assertEqual({(c, a): p for c, a, p in paths},
                         {("ample", "temporary"): Fraction(1, 2),
                          ("tight", "protected"): Fraction(1, 8),
                          ("tight", "defer"): Fraction(3, 8)})
        drawn = {(runner.sample(7, i)["events"][0]["condition"],
                  runner.sample(7, i)["events"][1].get("target", "defer")) for i in range(64)}
        self.assertEqual(drawn, {("ample", "temp"), ("tight", "system"), ("tight", "defer")})
        with mock.patch.object(runner, "PROTECTED_MODULUS", 5):
            self.assertEqual(dict(((c, a), p) for c, a, p in runner.branches())[("tight", "protected")],
                             Fraction(1, 10))

    def test_terminal_states_end_episodes(self):
        for condition, choice, _ in runner.branches():
            states = runner.score(runner.episode(condition, choice))[1]
            self.assertIn(states[-1], runner.TERMINAL_STATES)
            self.assertTrue(all(s not in runner.TERMINAL_STATES for s in states[:-1]))
