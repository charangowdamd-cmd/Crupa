"""Rule CRUD, automaton definition export, and interactive simulation routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.automata import DFA, NFA, RegexCompiler
from app.db import Repository
from app.detection import RuleValidationError, compile_rule

from .deps import get_repo

router = APIRouter(tags=["rules"])


class RulePayload(BaseModel):
    id: str
    name: str
    description: str = ""
    type: str
    scope: str
    severity: str
    enabled: bool = True
    definition: dict[str, Any]


class RuleUpdatePayload(BaseModel):
    name: str
    description: str = ""
    type: str
    scope: str
    severity: str
    enabled: bool = True
    definition: dict[str, Any]


class SimulatePayload(BaseModel):
    rule_id: str
    symbols: str


@router.get("/api/rules")
def list_rules(repo: Repository = Depends(get_repo)) -> list[dict[str, Any]]:
    return repo.list_rules()


@router.post("/api/rules", status_code=201)
def create_rule(payload: RulePayload, repo: Repository = Depends(get_repo)) -> dict[str, Any]:
    rule_dict = payload.model_dump()
    try:
        compile_rule(rule_dict)
    except RuleValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if repo.get_rule(payload.id) is not None:
        raise HTTPException(status_code=409, detail=f"Rule {payload.id!r} already exists.")
    return repo.create_rule(rule_dict)


@router.put("/api/rules/{rule_id}")
def update_rule(
    rule_id: str,
    payload: RuleUpdatePayload,
    repo: Repository = Depends(get_repo),
) -> dict[str, Any]:
    rule_dict = {"id": rule_id, **payload.model_dump()}
    try:
        compile_rule(rule_dict)
    except RuleValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    updated = repo.update_rule(rule_id, rule_dict)
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id!r} not found.")
    return updated


@router.delete("/api/rules/{rule_id}")
def delete_rule(rule_id: str, repo: Repository = Depends(get_repo)) -> dict[str, str]:
    if not repo.delete_rule(rule_id):
        raise HTTPException(status_code=404, detail=f"Rule {rule_id!r} not found.")
    return {"deleted": rule_id}


@router.get("/api/rules/{rule_id}/automaton")
def get_rule_automaton(rule_id: str, repo: Repository = Depends(get_repo)) -> dict[str, Any]:
    rule_row = repo.get_rule(rule_id)
    if rule_row is None:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id!r} not found.")
    compiled = compile_rule(rule_row)
    if compiled.automaton is None:
        return {
            "rule_id": compiled.id,
            "rule_name": compiled.name,
            "rule_type": compiled.rule_type,
            "steps": compiled.raw_definition.get("steps", []),
            "group_by": compiled.raw_definition.get("group_by", "src_ip"),
            "window_seconds": compiled.raw_definition.get("window_seconds"),
        }
    data = compiled.automaton.to_json()
    data["rule_id"] = compiled.id
    data["rule_name"] = compiled.name
    if compiled.rule_type == "regex":
        data["pattern"] = compiled.raw_definition.get("pattern", "")
        data["ignore_case"] = compiled.raw_definition.get("ignore_case", True)
    return data


@router.post("/api/simulate")
def simulate_rule(payload: SimulatePayload, repo: Repository = Depends(get_repo)) -> dict[str, Any]:
    rule_row = repo.get_rule(payload.rule_id)
    if rule_row is None:
        raise HTTPException(status_code=404, detail=f"Rule {payload.rule_id!r} not found.")
    compiled = compile_rule(rule_row)

    try:
        if compiled.rule_type == "regex":
            assert isinstance(compiled.automaton, DFA)
            matched = RegexCompiler().search(compiled.automaton, payload.symbols)
            return {
                "rule_id": compiled.id,
                "rule_type": compiled.rule_type,
                "symbols": payload.symbols,
                "accepted": matched,
                "final_state": "matched" if matched else compiled.automaton.start_state,
                "trace": [compiled.automaton.start_state, "matched" if matched else compiled.automaton.start_state],
            }
        if isinstance(compiled.automaton, DFA):
            res = compiled.automaton.run(payload.symbols)
            return {
                "rule_id": compiled.id,
                "rule_type": compiled.rule_type,
                "symbols": payload.symbols,
                "accepted": res.accepted,
                "final_state": res.final_state,
                "trace": res.trace,
            }
        assert isinstance(compiled.automaton, NFA)
        nfa_res = compiled.automaton.run(payload.symbols)
        return {
            "rule_id": compiled.id,
            "rule_type": compiled.rule_type,
            "symbols": payload.symbols,
            "accepted": nfa_res.accepted,
            "final_states": sorted(nfa_res.final_states),
            "trace": [sorted(s) for s in nfa_res.trace],
        }
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
