from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ModelError(ValueError):
    pass


@dataclass(frozen=True)
class Transition:
    name: str
    source: str
    target: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "from": self.source, "to": self.target}


@dataclass(frozen=True)
class Invariant:
    identifier: str
    kind: str
    fact: str | None = None
    requires: str | None = None
    other: str | None = None

    def to_dict(self) -> dict[str, str]:
        out = {"id": self.identifier, "type": self.kind}
        if self.fact is not None:
            out["fact"] = self.fact
        if self.requires is not None:
            out["requires"] = self.requires
        if self.other is not None:
            out["other"] = self.other
        return out


@dataclass(frozen=True)
class Model:
    name: str
    initial: str
    states: dict[str, frozenset[str]]
    transitions: tuple[Transition, ...]
    invariants: tuple[Invariant, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "initial": self.initial,
            "states": {name: sorted(facts) for name, facts in sorted(self.states.items())},
            "transitions": [transition.to_dict() for transition in self.transitions],
            "invariants": [invariant.to_dict() for invariant in self.invariants],
        }


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise ModelError(message)


def parse_model(raw: dict[str, Any]) -> Model:
    _expect(isinstance(raw, dict), "model must be a JSON object")
    name = raw.get("name")
    initial = raw.get("initial")
    states_raw = raw.get("states")
    transitions_raw = raw.get("transitions")
    invariants_raw = raw.get("invariants")
    _expect(isinstance(name, str) and name, "model.name must be a nonempty string")
    _expect(isinstance(initial, str) and initial, "model.initial must be a nonempty string")
    _expect(isinstance(states_raw, dict) and states_raw, "model.states must be a nonempty object")
    _expect(isinstance(transitions_raw, list), "model.transitions must be a list")
    _expect(isinstance(invariants_raw, list) and invariants_raw, "model.invariants must be a nonempty list")
    _expect(initial in states_raw, "initial state is not declared")

    states: dict[str, frozenset[str]] = {}
    for state, facts in states_raw.items():
        _expect(isinstance(state, str) and state, "state names must be nonempty strings")
        _expect(isinstance(facts, list), f"facts for state {state} must be a list")
        _expect(all(isinstance(fact, str) and fact for fact in facts), f"facts for state {state} must be nonempty strings")
        states[state] = frozenset(facts)

    transitions: list[Transition] = []
    names: set[str] = set()
    for index, item in enumerate(transitions_raw):
        _expect(isinstance(item, dict), f"transition {index} must be an object")
        transition_name = item.get("name")
        source = item.get("from")
        target = item.get("to")
        _expect(isinstance(transition_name, str) and transition_name, f"transition {index} needs a name")
        _expect(transition_name not in names, f"duplicate transition name {transition_name}")
        _expect(source in states, f"transition {transition_name} has unknown source {source}")
        _expect(target in states, f"transition {transition_name} has unknown target {target}")
        names.add(transition_name)
        transitions.append(Transition(transition_name, source, target))

    invariants: list[Invariant] = []
    invariant_ids: set[str] = set()
    for index, item in enumerate(invariants_raw):
        _expect(isinstance(item, dict), f"invariant {index} must be an object")
        identifier = item.get("id")
        kind = item.get("type")
        _expect(isinstance(identifier, str) and identifier, f"invariant {index} needs an id")
        _expect(identifier not in invariant_ids, f"duplicate invariant id {identifier}")
        invariant_ids.add(identifier)
        if kind == "never":
            fact = item.get("fact")
            _expect(isinstance(fact, str) and fact, f"invariant {identifier} needs fact")
            invariants.append(Invariant(identifier, kind, fact=fact))
        elif kind == "requires":
            fact = item.get("fact")
            requires = item.get("requires")
            _expect(isinstance(fact, str) and fact, f"invariant {identifier} needs fact")
            _expect(isinstance(requires, str) and requires, f"invariant {identifier} needs requires")
            invariants.append(Invariant(identifier, kind, fact=fact, requires=requires))
        elif kind == "mutex":
            fact = item.get("fact")
            other = item.get("other")
            _expect(isinstance(fact, str) and fact, f"invariant {identifier} needs fact")
            _expect(isinstance(other, str) and other, f"invariant {identifier} needs other")
            invariants.append(Invariant(identifier, kind, fact=fact, other=other))
        else:
            raise ModelError(f"invariant {identifier} has unsupported type {kind!r}")

    return Model(name, initial, states, tuple(transitions), tuple(invariants))


def load_model(path: str | Path) -> Model:
    with open(path, encoding="utf-8") as handle:
        return parse_model(json.load(handle))


def reachable_paths(model: Model) -> dict[str, list[Transition]]:
    paths: dict[str, list[Transition]] = {model.initial: []}
    queue: deque[str] = deque([model.initial])
    while queue:
        state = queue.popleft()
        for transition in model.transitions:
            if transition.source != state or transition.target in paths:
                continue
            paths[transition.target] = [*paths[state], transition]
            queue.append(transition.target)
    return paths


def invariant_triggered(invariant: Invariant, facts: frozenset[str]) -> bool:
    if invariant.kind in {"never", "requires"}:
        return invariant.fact in facts
    if invariant.kind == "mutex":
        return invariant.fact in facts and invariant.other in facts
    raise ModelError(f"unsupported invariant type {invariant.kind}")


def invariant_violates(invariant: Invariant, facts: frozenset[str]) -> bool:
    if invariant.kind == "never":
        return invariant.fact in facts
    if invariant.kind == "requires":
        return invariant.fact in facts and invariant.requires not in facts
    if invariant.kind == "mutex":
        return invariant.fact in facts and invariant.other in facts
    raise ModelError(f"unsupported invariant type {invariant.kind}")


def verify_model(model: Model) -> dict[str, Any]:
    paths = reachable_paths(model)
    invariant_results: list[dict[str, Any]] = []
    for invariant in model.invariants:
        violation: dict[str, Any] | None = None
        triggered = False
        for state in sorted(paths):
            facts = model.states[state]
            if invariant_triggered(invariant, facts):
                triggered = True
            if invariant_violates(invariant, facts):
                violation = {
                    "state": state,
                    "facts": sorted(facts),
                    "path": [transition.to_dict() for transition in paths[state]],
                }
                break
        invariant_results.append(
            {
                "id": invariant.identifier,
                "type": invariant.kind,
                "status": "fail" if violation else "pass",
                "triggered": triggered,
                "vacuously_true": violation is None and not triggered,
                "violation": violation,
            }
        )
    failures = [item for item in invariant_results if item["status"] == "fail"]
    return {
        "status": "violation" if failures else "verified",
        "model": model.name,
        "reachable_state_count": len(paths),
        "declared_state_count": len(model.states),
        "unreachable_states": sorted(set(model.states) - set(paths)),
        "transition_count": len(model.transitions),
        "invariant_count": len(model.invariants),
        "failed_invariants": [item["id"] for item in failures],
        "vacuously_true_invariants": [item["id"] for item in invariant_results if item["vacuously_true"]],
        "invariants": invariant_results,
    }
