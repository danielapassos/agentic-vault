import unittest

from recovery import check, classify


class TestRecovery(unittest.TestCase):
    def test_expired(self):
        current = {
            "required_actions": [
                {
                    "type": "computer_use_approval_request",
                    "request": {"type": "browser_authentication"},
                }
            ]
        }
        self.assertIn("secure sign-in", classify(current))
        current["required_actions"].clear()
        self.assertIn("verify account", classify(current))

    def test_isolation(self):
        calls = []

        def fetch(sid):
            calls.append(sid)
            if sid == "a":
                raise TimeoutError("private details")
            return {"id": sid, "required_actions": [{"type": "other"}]}

        result = check({"instagram": "a", "threads": "b"}, fetch)
        self.assertEqual(calls, ["a", "a", "b"])
        self.assertNotIn("private", str(result))
        self.assertIn("unknown", result["instagram"])
        self.assertIn("other approval", result["threads"])
        self.assertIn("no API", result["tiktok"])

    def test_wrong_session(self):
        self.assertEqual(
            check({"threads": "a"}, lambda _: {"id": "b", "required_actions": []})["threads"],
            "unknown",
        )

    def test_missing(self):
        self.assertEqual(classify({}), "unknown")
