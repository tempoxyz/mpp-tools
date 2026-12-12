"""Controls for the shared charge binding oracle."""

import unittest

from charge_binding import check, scenario


class BindingTest(unittest.TestCase):
    def test_single_field_changes_with_and_without_rebinding(self):
        case = scenario(10, 12)
        self.assertEqual(case, scenario(10, 12))
        terms = case["server"]["routes"][0]["offers"][0]["request"]
        changes = case["steps"][1:-1]
        self.assertEqual(len(changes), 32)
        for first, second in zip(changes[::2], changes[1::2], strict=True):
            a, b = first["credential"], second["credential"]
            self.assertEqual(a["rebind"], False)
            self.assertEqual(b, {**a, "rebind": True})
            [(key, value)] = a["mutate"]["request"].items()
            self.assertNotEqual(value, terms[key])

    def test_rejects_side_effects_and_a_server_that_always_refuses(self):
        case = scenario(0, 0)
        results = [
            {"name": s["name"], "status": 402, "handled": 0, "settled": 0}
            for s in case["steps"]
        ]
        results[-1].update(status=200, handled=1, settled=1)
        check("test", case, results)
        for index, change in [
            (1, {"handled": 1}),
            (2, {"settled": 1}),
            (3, {"receipt": {}}),
            (-1, {"status": 402, "handled": 0, "settled": 0}),
        ]:
            rows = results.copy()
            rows[index] = {**rows[index], **change}
            with self.subTest(change=change), self.assertRaises(AssertionError):
                check("test", case, rows)
