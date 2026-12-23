from __future__ import annotations

import json
import unittest
from unittest import mock

from diff_fuzz import (
    ALLOWLIST_PATH,
    MAX_FIELD_DEPTH,
    VECTOR_FILES,
    Divergence,
    DivergenceKind,
    Fuzzer,
    FuzzOperation,
    Outcome,
    Scenario,
    _numbers,
    _rejected_credential,
    b64url,
    classify,
    diff_fields,
    find_allowlisted,
    load_allowlist,
    normalize_value,
    opaque_wire,
    outcome,
    parse_allowlist,
    render_finding,
    vector_scenario,
)
from harness import validate_value, validate_vector_scenarios
from models import AdapterResponse, JsonObject, JsonValue


def entry(**overrides: JsonValue) -> JsonObject:
    raw: JsonObject = {
        "id": "python-scheme-space",
        "adapters": ["python"],
        "operations": ["challenge.parse"],
        "kinds": ["rejects"],
        "category": "harmless",
        "reason": "pympp accepts only SP after Payment",
    }
    raw.update(overrides)
    return raw


REFERENCE: AdapterResponse = {"ok": True, "value": {"id": "a"}}
ACTUAL: AdapterResponse = {"ok": False, "error": {"type": "parse_error", "message": "bad"}}


def divergence(
    *,
    operation: FuzzOperation = "challenge.parse",
    adapter: str = "python",
    kind: DivergenceKind = "rejects",
    fields: tuple[str, ...] = (),
    input: JsonValue = None,
    reference: AdapterResponse = REFERENCE,
    actual: AdapterResponse = ACTUAL,
) -> Divergence:
    """A challenge.parse rejection by python unless overridden; input defaults to a tab after the scheme."""
    if input is None:
        input = {"header": 'Payment\tid="a"'}
    return Divergence(operation, adapter, kind, fields, input, reference, actual)


class OpaqueWireTests(unittest.TestCase):
    def test_jcs_orders_supplementary_key_before_private_use_key(self):
        # The nightly seed 2327914601 minimized to these two keys.
        for keys in [("\ue000", "\U00010000"), ("\U00010000", "\ue000")]:
            self.assertEqual(opaque_wire(dict.fromkeys(keys, "")), "eyLwkICAIjoiIiwi7oCAIjoiIn0")


class NormalizeTests(unittest.TestCase):
    def test_null_optional_fields_count_as_absent(self) -> None:
        value: JsonObject = {"id": "a", "realm": "r", "method": "m", "intent": "i", "request": {}, "expires": None}
        self.assertEqual(
            normalize_value("challenge.parse", value),
            {"id": "a", "realm": "r", "method": "m", "intent": "i", "request": {}},
        )

    def test_empty_optional_fields_count_as_absent_but_required_ones_stay(self) -> None:
        value: JsonObject = {
            "id": "a",
            "realm": "",
            "method": "m",
            "intent": "i",
            "request": {},
            "description": "",
            "opaque": "",
        }
        self.assertEqual(
            normalize_value("challenge.parse", value),
            {"id": "a", "realm": "", "method": "m", "intent": "i", "request": {}},
        )
        receipt: JsonObject = {"status": "success", "timestamp": "t", "reference": "r", "externalId": "", "extra": {}}
        self.assertEqual(
            normalize_value("receipt.parse", receipt), {"status": "success", "timestamp": "t", "reference": "r"}
        )

    def test_large_integers_compare_as_doubles(self) -> None:
        reference: JsonObject = {
            "status": "success",
            "timestamp": "t",
            "reference": "r",
            "extra": {"amount": 55411802852030330},
        }
        actual: JsonObject = {
            "status": "success",
            "timestamp": "t",
            "reference": "r",
            "extra": {"amount": 5.541180285203033e16},
        }
        self.assertEqual(normalize_value("receipt.parse", reference), normalize_value("receipt.parse", actual))

    def test_nulls_inside_request_are_kept(self) -> None:
        value: JsonObject = {"id": "a", "request": {"memo": None}}
        normalized = normalize_value("challenge.parse", value)
        assert isinstance(normalized, dict)
        self.assertEqual(normalized["request"], {"memo": None})

    def test_credential_challenge_request_compares_decoded(self) -> None:
        encoded: JsonObject = {
            "challenge": {"id": "a", "request": "eyJhIjoxfQ", "digest": None},
            "payload": {},
            "source": None,
        }
        decoded: JsonObject = {"challenge": {"id": "a", "request": {"a": 1}}, "payload": {}}
        self.assertEqual(
            normalize_value("credential.parse", encoded),
            normalize_value("credential.parse", decoded),
        )

    def test_deeply_nested_values_normalize_without_recursion(self) -> None:
        # The huge_json request strategies decode to 2000 and 5000 levels.
        for raw in ('{"a":' * 2000 + "1" + "}" * 2000, "[" * 5000 + "]" * 5000):
            request = b64url(raw)
            challenge: JsonObject = {"id": "a", "realm": "r", "method": "m", "intent": "i", "request": request}
            normalized = normalize_value("challenge.parse", challenge)
            assert isinstance(normalized, dict)
            self.assertEqual(normalized["request"], json.loads(raw))
            credential = normalize_value("credential.parse", {"challenge": challenge, "payload": json.loads(raw)})
            assert isinstance(credential, dict)
            self.assertEqual(credential["payload"], json.loads(raw))
            response: AdapterResponse = {"ok": True, "value": {**challenge, "request": json.loads(raw)}}
            self.assertEqual(outcome("challenge.parse", response), {"class": "ok", "value": normalized})

    def test_opaque_entries_match_only_an_opaque_that_is_not_an_object_of_strings(self) -> None:
        allowlist = load_allowlist(ALLOWLIST_PATH)
        failed: AdapterResponse = {
            "ok": False,
            "error": {"type": "parse_error", "message": "mpp: invalid opaque field: x"},
        }
        accepted: AdapterResponse = {"ok": True, "value": {}}
        base = 'Payment id="x", realm="r", method="a", intent="a", request="e30", opaque='
        for opaque, allowed in [
            (b64url('{"a":"b"}'), False),
            (b64url("{}"), False),
            (b64url('{"a":1}'), True),
            (b64url("[1]"), True),
            (b64url("nope"), True),
            ("!!", True),
        ]:
            divergence = Divergence(
                "challenge.parse", "go", "rejects", (), {"header": base + f'"{opaque}"'}, accepted, failed
            )
            entry = find_allowlisted(allowlist, divergence)
            self.assertEqual(entry is not None and entry.id == "opaque-must-be-json-object", allowed, opaque)
        echo = {"id": "x", "realm": "r", "method": "a", "intent": "a", "request": "e30"}
        failed_echo: AdapterResponse = {
            "ok": False,
            "error": {"type": "parse_error", "message": "mpp: invalid credential opaque field: x"},
        }
        for opaque, allowed in [(b64url('{"a":"b"}'), False), (b64url("nope"), True)]:
            header = "Payment " + b64url(json.dumps({"challenge": {**echo, "opaque": opaque}, "payload": {}}))
            divergence = Divergence("credential.parse", "go", "rejects", (), {"header": header}, accepted, failed_echo)
            self.assertEqual(find_allowlisted(allowlist, divergence) is not None, allowed, opaque)

    def test_findings_on_deeply_nested_values_render(self) -> None:
        # Indented JSON recurses per level; a finding on a huge_json request must still print.
        raw = '{"a":' * 2000 + "1" + "}" * 2000
        challenge: JsonObject = {"id": "a", "realm": "r", "method": "m", "intent": "i", "request": b64url(raw)}
        reference: AdapterResponse = {"ok": True, "value": {**challenge, "request": json.loads(raw)}}
        actual: AdapterResponse = {"ok": False, "error": {"type": "parse_error", "message": "too deep"}}
        header = 'Payment id="a", realm="r", method="m", intent="i", request="' + b64url(raw) + '"'
        divergence = Divergence("challenge.parse", "rust", "rejects", (), {"header": header}, reference, actual)
        rendered = render_finding(divergence)
        self.assertIn("vector scenario for vectors/", rendered)
        self.assertIn('"a":{"a":', rendered.replace(" ", ""))

    def test_large_integers_deep_inside_values_compare_as_doubles(self) -> None:
        value: JsonValue = 2**60
        for depth in range(3000):
            value = [value] if depth % 2 else {"k": value}
        normalized = _numbers(value)
        for depth in reversed(range(3000)):
            if depth % 2:
                assert isinstance(normalized, list)
                normalized = normalized[0]
            else:
                assert isinstance(normalized, dict)
                normalized = normalized["k"]
        self.assertEqual(normalized, float(2**60))
        self.assertIsInstance(normalized, float)

    def test_outcome_classes(self) -> None:
        self.assertEqual(
            outcome("receipt.parse", {"ok": True, "value": {"status": "success", "method": None}}),
            {"class": "ok", "value": {"status": "success"}},
        )
        self.assertEqual(
            outcome("receipt.parse", {"ok": False, "error": {"type": "parse_error", "message": "x"}}),
            {"class": "error", "type": "parse_error"},
        )
        self.assertEqual(
            outcome("receipt.parse", {"ok": False, "error": {"type": "unknown_error", "message": "Timeout"}})["class"],
            "crash",
        )


class ErrorCauseTests(unittest.TestCase):
    def test_input_values_do_not_split_causes(self) -> None:
        from diff_fuzz import error_cause

        self.assertEqual(
            error_cause("Invalid payment method id: 'a0'"),
            error_cause("Invalid payment method id: 'zz9'"),
        )
        self.assertEqual(error_cause("illegal base64 data at input byte 12"), "illegal base64 data at input byte _")

    def test_mppx_issue_lists_reduce_to_paths_and_codes(self) -> None:
        from diff_fuzz import error_cause

        message = json.dumps([{"code": "invalid_type", "path": ["method"], "message": "Invalid input"}], indent=2)
        self.assertEqual(error_cause(message), "method:invalid_type")


class ClassifyTests(unittest.TestCase):
    ok: Outcome = {"class": "ok", "value": {"id": "a", "request": {"x": 1}}}
    error: Outcome = {"class": "error", "type": "parse_error"}
    crash: Outcome = {"class": "crash", "message": "boom"}

    def test_matching_outcomes_do_not_diverge(self) -> None:
        self.assertIsNone(classify(self.ok, {"class": "ok", "value": {"id": "a", "request": {"x": 1}}}))
        self.assertIsNone(classify(self.error, {"class": "error", "type": "parse_error"}))
        self.assertIsNone(classify(self.crash, self.crash))

    def test_success_class_mismatches(self) -> None:
        self.assertEqual(classify(self.error, self.ok), ("accepts", ()))
        self.assertEqual(classify(self.ok, self.error), ("rejects", ()))
        self.assertEqual(classify(self.ok, self.crash), ("crash", ()))
        self.assertEqual(classify(self.crash, self.ok), ("reference_crash", ()))

    def test_value_mismatch_names_fields(self) -> None:
        actual: Outcome = {"class": "ok", "value": {"id": "b", "request": {"x": 2}, "extra": 1}}
        self.assertEqual(classify(self.ok, actual), ("value", ("extra", "id", "request")))

    def test_diff_fields_descends_into_challenge_but_not_opaque_values(self) -> None:
        expected: JsonObject = {"challenge": {"id": "a", "request": {"a": 1, "b": 2}}, "payload": {"x": 1}}
        actual: JsonObject = {"challenge": {"id": "b", "request": {"a": 1, "b": 3}}, "payload": {"x": 2}}
        self.assertEqual(diff_fields(expected, actual), ("challenge.id", "challenge.request", "payload"))

    def test_diff_fields_stops_naming_fields_in_deeply_nested_values(self) -> None:
        expected: JsonObject = {"a": 1}
        actual: JsonObject = {"a": 2}
        for _ in range(3000):
            expected, actual = {"a": expected}, {"a": actual}
        fields = diff_fields({"id": "x", "extra-field": expected}, {"id": "x", "extra-field": actual})
        self.assertEqual(fields, ("extra-field" + ".a" * (MAX_FIELD_DEPTH - 1),))
        self.assertEqual(
            classify({"class": "ok", "value": expected}, {"class": "ok", "value": actual}),
            ("value", (".".join(["a"] * MAX_FIELD_DEPTH),)),
        )


class AllowlistTests(unittest.TestCase):
    def test_checked_in_allowlist_is_valid(self) -> None:
        for item in load_allowlist(ALLOWLIST_PATH):
            self.assertTrue(item.reason)

    def test_matches_adapter_operation_and_kind(self) -> None:
        entries = parse_allowlist({"entries": [entry()]})
        self.assertIsNotNone(find_allowlisted(entries, divergence()))
        self.assertIsNone(find_allowlisted(entries, divergence(adapter="go")))
        self.assertIsNone(find_allowlisted(entries, divergence(kind="accepts")))
        self.assertIsNone(find_allowlisted(entries, divergence(operation="credential.parse")))

    def test_wildcard_adapter(self) -> None:
        entries = parse_allowlist({"entries": [entry(adapters=["*"])]})
        self.assertIsNotNone(find_allowlisted(entries, divergence(adapter="go")))

    def test_input_pattern_matches_header(self) -> None:
        entries = parse_allowlist({"entries": [entry(inputPattern=r"^Payment\t")]})
        self.assertIsNotNone(find_allowlisted(entries, divergence()))
        self.assertIsNone(find_allowlisted(entries, divergence(input={"header": 'Payment  id="a"'})))

    def test_fields_must_cover_every_differing_field(self) -> None:
        entries = parse_allowlist({"entries": [entry(kinds=["value"], fields=["timestamp"])]})
        self.assertIsNotNone(find_allowlisted(entries, divergence(kind="value", fields=("timestamp",))))
        self.assertIsNone(find_allowlisted(entries, divergence(kind="value", fields=("timestamp", "method"))))

    def test_value_fields_compose_across_entries(self) -> None:
        entries = parse_allowlist(
            {
                "entries": [
                    entry(id="a", kinds=["value"], fields=["timestamp"]),
                    entry(id="b", kinds=["value"], fields=["extra"]),
                ]
            }
        )
        self.assertIsNotNone(find_allowlisted(entries, divergence(kind="value", fields=("extra", "timestamp"))))
        self.assertIsNone(find_allowlisted(entries, divergence(kind="value", fields=("extra", "method"))))

    def test_message_pattern_matches_failing_side(self) -> None:
        entries = parse_allowlist({"entries": [entry(messagePattern="Invalid payment method")]})
        rejected = divergence(
            actual={"ok": False, "error": {"type": "parse_error", "message": "Invalid payment method id: 'a0'"}}
        )
        self.assertIsNotNone(find_allowlisted(entries, rejected))
        self.assertIsNone(find_allowlisted(entries, divergence()))

    def test_decoded_pattern_matches_credential_and_receipt_json(self) -> None:
        entries = parse_allowlist(
            {
                "entries": [
                    entry(
                        operations=["credential.parse", "receipt.parse"],
                        kinds=["accepts"],
                        decodedPattern='(?m)^(challenge|receipt): .*"expires":null',
                    )
                ]
            }
        )
        token = b64url('{"challenge":{"id":"0","expires": null},"payload":{}}')
        credential = divergence(operation="credential.parse", kind="accepts", input={"header": f"Payment {token}"})
        self.assertIsNotNone(find_allowlisted(entries, credential))
        receipt = divergence(operation="receipt.parse", kind="accepts", input={"header": b64url('{"expires":null}')})
        self.assertIsNotNone(find_allowlisted(entries, receipt))
        in_payload = b64url('{"challenge":{"id":"0"},"payload":{"expires":null}}')
        other = divergence(operation="credential.parse", kind="accepts", input={"header": f"Payment {in_payload}"})
        self.assertIsNone(find_allowlisted(entries, other))
        self.assertIsNone(find_allowlisted(entries, divergence(kind="accepts")))

    def test_decoded_pattern_sees_the_credential_members(self) -> None:
        entries = parse_allowlist(
            {
                "entries": [
                    entry(
                        operations=["credential.parse"],
                        kinds=["accepts"],
                        decodedPattern='(?m)^credential: .*"source":null',
                    )
                ]
            }
        )
        token = b64url('{"challenge":{"id":"0"},"payload":{},"source":null}')
        credential = divergence(operation="credential.parse", kind="accepts", input={"header": f"Payment {token}"})
        self.assertIsNotNone(find_allowlisted(entries, credential))
        in_challenge = b64url('{"challenge":{"id":"0","source":null},"payload":{}}')
        echo = divergence(operation="credential.parse", kind="accepts", input={"header": f"Payment {in_challenge}"})
        self.assertIsNone(find_allowlisted(entries, echo))

    def test_decoded_pattern_sees_the_request(self) -> None:
        entries = parse_allowlist(
            {
                "entries": [
                    entry(
                        operations=["credential.parse", "challenge.parse"],
                        kinds=["value"],
                        decodedPattern='(?m)^request: .*"__proto__"',
                    )
                ]
            }
        )
        request = b64url('{"__proto__":null}')
        token = b64url(json.dumps({"challenge": {"id": "0", "request": request}, "payload": {}}))
        credential = divergence(operation="credential.parse", kind="value", input={"header": f"Payment {token}"})
        self.assertIsNotNone(find_allowlisted(entries, credential))
        header = f'Payment id="0", realm="r", method="a", intent="a", request="{request}"'
        challenge = divergence(kind="value", input={"header": header})
        self.assertIsNotNone(find_allowlisted(entries, challenge))
        plain = divergence(kind="value", input={"header": header.replace(request, "e30")})
        self.assertIsNone(find_allowlisted(entries, plain))

    def test_rejects_invalid_entries(self) -> None:
        cases: list[tuple[JsonObject, str]] = [
            ({"entries": [entry(reason="")]}, "reason"),
            ({"entries": [entry(kinds=["different"])]}, "unknown kinds"),
            ({"entries": [entry(operations=["http.payment_request"])]}, "unknown operations"),
            ({"entries": [entry(category="maybe")]}, "category"),
            ({"entries": [entry(inputPattern="(")]}, "inputPattern"),
            ({"entries": [entry(decodedPattern="(")]}, "decodedPattern"),
            ({"entries": [entry(), entry()]}, "duplicates id"),
            ({"entries": [entry(extra=True)]}, "unknown keys"),
            ({"entries": [entry(adapters=[])]}, "adapters"),
            ({}, "entries list"),
        ]
        for document, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                parse_allowlist(document)


class FuzzAdaptersTest(unittest.TestCase):
    def test_invalid_method_format_compares_decoded_requests(self) -> None:
        def header(request: str, method: str = "a0") -> str:
            echo = {"method": method, "request": b64url(request)}
            return "Payment " + b64url(json.dumps({"challenge": echo, "payload": {}}))

        first = header('{"amount":null,"":null}')
        second = header('{"":null,"amount":null}')
        self.assertNotEqual(first, second)
        self.assertEqual(_rejected_credential(first), _rejected_credential(second))
        self.assertEqual(
            diff_fields(_rejected_credential(first), _rejected_credential(header('{"amount":1,"":null}'))),
            ("challenge.request",),
        )
        self.assertNotEqual(_rejected_credential(first), _rejected_credential(header("{}", "b1")))
        for raw in (first + "=", "Payment !", header("{}", "tempo"), "Payment " + b64url("[]")):
            self.assertEqual(_rejected_credential(raw), {"unparseable": raw})

    def test_rejected_format_stays_distinct_from_success(self) -> None:
        doc: JsonObject = {"challenge": {"method": "a0", "request": "e30"}, "payload": {}}
        result = _rejected_credential("Payment " + b64url(json.dumps(doc)))
        self.assertEqual(diff_fields(result, normalize_value("credential.parse", doc)), ("unparseable",))

    def test_only_process_errors_retry_and_unsupported_adapters_are_skipped(self) -> None:
        config = mock.Mock(capabilities=["challenge.parse"])
        other = mock.Mock(capabilities=[])
        sessions = {config: mock.Mock(adapter=config), other: mock.Mock(adapter=other)}
        with mock.patch("diff_fuzz.AdapterSession", side_effect=sessions.__getitem__):
            fuzzer = Fuzzer({"typescript": config, "other": other}, [])
            self.addCleanup(fuzzer.close)
            session = sessions[config]
            session.call.side_effect = [
                {"ok": False, "error": {"message": "Timeout"}},
                {"ok": False, "error": {"type": "parse_error", "message": "invalid"}},
            ]
            self.assertEqual(fuzzer.check("challenge.parse", {"header": "bad"}), [])
            self.assertEqual(session.call.call_count, 2)
            sessions[other].call.assert_not_called()


def reproducer(found: Divergence) -> Scenario:
    """The vector scenario of a divergence the fuzzer can reproduce."""
    scenario = vector_scenario(found)
    assert scenario is not None
    return scenario


class VectorScenarioTests(unittest.TestCase):
    def assert_valid_vector(self, operation: str, scenario: Scenario) -> None:
        commands = {
            "challenge.parse": {"parse": "challenge.parse", "format": "challenge.format"},
            "challenge.format": {"parse": "challenge.parse", "format": "challenge.format"},
            "receipt.parse": {"parse": "receipt.parse", "format": "receipt.format"},
            "base64url.decode": {"parse": "base64url.decode", "format": "base64url.encode"},
            "challenge.id": {"generate": "challenge.id"},
        }[operation]
        vector = {
            "version": "1.0.0",
            "description": "fuzz",
            "spec_ref": "fuzz",
            "commands": commands,
            "scenarios": [scenario],
        }
        validate_value(vector, "vector.schema.json", "fuzz vector")
        validate_vector_scenarios(vector, "fuzz vector")

    def test_parse_success_reproducer(self) -> None:
        value: JsonObject = {"id": "a", "realm": "r", "method": "m", "intent": "i", "request": {}}
        scenario = reproducer(divergence(reference={"ok": True, "value": value}))
        self.assertEqual(scenario["wire"], 'Payment\tid="a"')
        self.assertEqual(scenario["object"], value)
        self.assertEqual(scenario["tests"], {"parse": True})
        self.assert_valid_vector("challenge.parse", scenario)

    def test_parse_error_reproducer(self) -> None:
        scenario = reproducer(
            divergence(
                operation="receipt.parse",
                kind="accepts",
                input={"header": "=e30"},
                reference={"ok": False, "error": {"type": "parse_error", "message": "x"}},
                actual={"ok": True, "value": {}},
            )
        )
        self.assertNotIn("object", scenario)
        self.assertEqual(scenario["tests"], {"parse": {"success": False, "error_type": "parse_error"}})
        self.assert_valid_vector("receipt.parse", scenario)

    def test_format_and_text_and_generate_reproducers(self) -> None:
        challenge: JsonObject = {"id": "a", "realm": "r", "method": "m", "intent": "i", "request": {}}
        scenario = reproducer(
            divergence(
                operation="challenge.format",
                kind="value",
                input=challenge,
                reference={"ok": True, "value": {"header": 'Payment id="a"'}},
            )
        )
        self.assertEqual(scenario["object"], challenge)
        self.assertEqual(scenario["wire"], 'Payment id="a"')
        self.assertEqual(scenario["tests"], {"format": "exact"})
        self.assertEqual(scenario["adapters"], ["typescript", "python"])
        self.assert_valid_vector("challenge.format", scenario)

        scenario = reproducer(
            divergence(
                operation="challenge.format",
                kind="rejects",
                input=challenge,
                reference={"ok": True, "value": {"header": 'Payment id="a"'}},
            )
        )
        self.assertEqual(scenario["tests"], {"format": True})
        self.assertNotIn("adapters", scenario)

        scenario = reproducer(
            divergence(
                operation="base64url.decode",
                input={"text": "YQ"},
                reference={"ok": True, "value": {"text": "a"}},
            )
        )
        self.assertEqual((scenario["encoded"], scenario["decoded"]), ("YQ", "a"))
        self.assert_valid_vector("base64url.decode", scenario)

        params: JsonObject = {"secretKey": "k", "realm": "r", "method": "m", "intent": "i", "request": {}}
        scenario = reproducer(
            divergence(
                operation="challenge.id",
                input=params,
                reference={"ok": True, "value": {"id": "abc"}},
            )
        )
        self.assertEqual((scenario["input"], scenario["expected"]), (params, "abc"))
        self.assert_valid_vector("challenge.id", scenario)

    def test_reference_crash_has_no_reproducer(self) -> None:
        self.assertIsNone(
            vector_scenario(
                divergence(
                    kind="reference_crash",
                    reference={"ok": False, "error": {"type": "unknown_error", "message": "boom"}},
                    actual={"ok": False, "error": {"type": "parse_error", "message": "bad"}},
                )
            )
        )

    def test_every_operation_names_a_vector_file(self) -> None:
        from harness import VECTORS_DIR

        for vector_file in VECTOR_FILES.values():
            self.assertTrue((VECTORS_DIR / vector_file).exists(), vector_file)

    def test_reproducer_is_json_serializable(self) -> None:
        json.dumps(vector_scenario(divergence()))


if __name__ == "__main__":
    unittest.main()
