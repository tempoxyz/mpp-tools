"""Check charge terms against real server adapters using the pair runner."""

import argparse
import random
import secrets

from harness import AdapterClient, discover_adapters
from models import JsonObject, PairScenario
from pair_runner import RaceFailure, StepFailed, StepSnapshot, run_scenario


def scenario(seed: int, examples: int) -> PairScenario:
    """Change one term at a time, with the original ID and a newly computed ID."""
    terms = {"amount": "100", "currency": "USD", "recipient": "merchant"}
    offer: JsonObject = {
        "method": "tempo",
        "intent": "charge",
        "request": terms,
        "expires": "2099-01-01T00:00:00Z",
    }
    route = {"path": "/paid", "offers": [offer]}
    # The same terms with another expiry, so its Challenge gets its own ID: a
    # server may settle each ID once.
    echo = {"path": "/paid-echo", "offers": [{**offer, "expires": "2099-01-02T00:00:00Z"}]}
    request: JsonObject = {"kind": "request", "path": route["path"]}
    steps: list[JsonObject] = [{**request, "name": "offer"}]
    changes = [
        ("amount", "99"),
        ("amount", "101"),
        ("currency", "EUR"),
        ("recipient", "other"),
    ]
    rng = random.Random(seed)
    for _ in range(examples):
        key = rng.choice(list(terms))
        if key == "amount":
            value = str(rng.randint(101, 2**64 - 1))
        elif key == "currency":
            value = "X" + "".join(rng.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ", k=2))
        else:
            value = f"merchant-{rng.getrandbits(64):016x}"
        changes.append((key, value))

    for i, (key, value) in enumerate(changes):
        for rebind in (False, True):
            steps.append(
                {
                    **request,
                    "name": f"{i}_{key}_{'rebound' if rebind else 'original'}",
                    "credential": {
                        "from": "offer",
                        "mutate": {"request": {key: value}},
                        "rebind": rebind,
                    },
                }
            )
    # Only consume the original offer after checking every refusal. Two
    # controls keep the refusals honest: "control_original" echoes a fresh
    # Challenge with its server-issued ID, so an echo path that changes what the
    # server binds cannot pass the original refusals vacuously; "control"
    # recomputes the ID from unchanged terms, so it fails unless rebinding derives
    # the same ID as the server and the rebound refusals are not vacuous either.
    steps += [
        {"kind": "request", "path": echo["path"], "name": "offer_echo"},
        {
            "kind": "request",
            "path": echo["path"],
            "name": "control_original",
            "credential": {"from": "offer_echo", "race": True},
        },
        {"kind": "request", "name": "after_race", "path": echo["path"], "replay": "control_original"},
        {**request, "name": "control", "credential": {"from": "offer", "rebind": True}},
    ]
    return PairScenario.model_validate(
        {
            "name": "charge_binding",
            "description": "Credentials for changed charge terms, with the original and a recomputed challenge ID.",
            "server": {"realm": "pairs.conformance", "routes": [route, echo], "counters": True},
            "steps": steps,
        }
    )


def check(server: str, case: PairScenario, results: list[StepSnapshot]) -> None:
    """Check observed side effects independently of the server's response code."""
    if len(results) != len(case.steps):
        raise AssertionError(f"{server}: expected {len(case.steps)} steps, observed {len(results)}")
    for step, row in zip(case.steps, results, strict=True):
        name = step.name
        paid = name.startswith("control")
        expected = (200, 1, 1) if paid else (402, 0, 0)
        actual = (row["status"], row["settled"], row["handled"])
        if row["name"] != name:
            raise AssertionError(f"{server} {name}: unexpected step {row['name']}")
        if row.get("exposed"):
            raise AssertionError(f"{server} {name}: exposed {', '.join(row['exposed'])}")
        if actual != expected:
            raise AssertionError(f"{server} {name}: expected status/settled/handled {expected}, observed {actual}")
        if not paid and "receipt" in row:
            raise AssertionError(f"{server} {name}: unexpected receipt")


def summary(row: StepSnapshot) -> str:
    """Describe a step by its observed side effects, never its request data."""
    fields = [f"{key}={row.get(key)}" for key in ("status", "settled", "handled")]
    if row.get("exposed"):
        fields.append(f"exposed={','.join(row['exposed'])}")
    if "receipt" in row:
        fields.append("receipt")
    return " ".join([row["name"], *fields])


def main() -> None:
    """Run the same reproducible mutations on each selected server."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapters", default="typescript,python,go,rust")
    parser.add_argument("--seed", type=int, default=secrets.randbits(32))
    parser.add_argument("--examples", type=int, default=0)
    args = parser.parse_args()
    if not 0 <= args.examples <= 100:
        parser.error("--examples must be between 0 and 100")
    print(f"charge binding --seed {args.seed} --examples {args.examples}", flush=True)
    case = scenario(args.seed, args.examples)
    adapters = discover_adapters()
    # One codec keeps the emitted credentials comparable across servers.
    codec = AdapterClient(adapters["go"])
    failed = False
    for name in args.adapters.split(","):
        if name not in adapters or "http.server" not in adapters[name].capabilities:
            parser.error(f"unsupported server: {name}")
        try:
            rows = run_scenario(codec, AdapterClient(adapters[name]), case, 0)
        except Exception as exc:  # report each server, then fail
            # Adapter errors, including startup stderr, may contain raw request data.
            step = f" at {exc.step}" if isinstance(exc, StepFailed) else ""
            detail = f": {exc.__cause__}" if isinstance(exc.__cause__, RaceFailure) else ""
            print(f"{name}: {type(exc).__name__}{step}{detail}", flush=True)
            if isinstance(exc, StepFailed):
                # Side effects of the steps that ran show whether a refusal leaked first.
                for row in exc.completed:
                    print(f"  {summary(row)}", flush=True)
            failed = True
            continue
        try:
            check(name, case, rows)
        except AssertionError as exc:
            print(str(exc), flush=True)
            failed = True
            continue
        print(f"{name}: {len(case.steps)} steps passed", flush=True)
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
