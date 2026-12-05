"""Rule CRUD, automaton definition export, and interactive simulation routes."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.automata import DFA, NFA, RegexCompiler
from app.db import Repository
from app.detection import PerIPDetector, RuleValidationError, compile_rule
from app.parser import ParserRegistry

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
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    false_positive_note: str = ""


class RuleUpdatePayload(BaseModel):
    name: str
    description: str = ""
    type: str
    scope: str
    severity: str
    enabled: bool = True
    definition: dict[str, Any]
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    false_positive_note: str = ""


class SimulatePayload(BaseModel):
    rule_id: str
    symbols: str


class RuleImportPayload(BaseModel):
    rules: list[RulePayload] = Field(min_length=1, max_length=500)


class RuleTestPayload(BaseModel):
    lines: list[str] = Field(min_length=1, max_length=500)
    format: str = "auto"


@router.get("/api/rules/export")
def export_rules(repo: Repository = Depends(get_repo)) -> dict[str, Any]:
    """Export configured rules as a versioned JSON document."""
    return {"schema_version": 1, "rules": repo.list_rules()}


@router.post("/api/rules/import", status_code=201)
def import_rules(payload: RuleImportPayload, repo: Repository = Depends(get_repo)) -> dict[str, Any]:
    """Validate then atomically import rules without overwriting existing IDs."""
    definitions = [item.model_dump() for item in payload.rules]
    ids: set[str] = set()
    try:
        for definition in definitions:
            if definition["id"] in ids:
                raise ValueError(f"Duplicate rule ID in import: {definition['id']}")
            ids.add(definition["id"])
            compile_rule(definition)
        imported = repo.import_rules(definitions)
    except RuleValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"imported": len(imported), "rules": imported}


@router.get("/api/rules/audit")
def get_rule_audit(
    rule_id: str | None = None,
    limit: int = 100,
    repo: Repository = Depends(get_repo),
) -> list[dict[str, Any]]:
    """List recent create, import, update, and delete snapshots."""
    return repo.list_rule_audit(limit=limit, rule_id=rule_id)


@router.get("/api/rules")
def list_rules(repo: Repository = Depends(get_repo)) -> list[dict[str, Any]]:
    return repo.list_rules()


@router.post("/api/rules/{rule_id}/test")
def test_rule_fixtures(
    rule_id: str,
    payload: RuleTestPayload,
    repo: Repository = Depends(get_repo),
) -> dict[str, Any]:
    """Run supplied fixture lines through the same detector used for scans."""
    definition = repo.get_rule(rule_id)
    if definition is None:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id!r} not found.")
    try:
        parser = ParserRegistry(load_plugins=False).detect(payload.lines[:10]) if payload.format == "auto" else ParserRegistry().get(payload.format)
        detector = PerIPDetector([compile_rule(definition)])
    except (RuleValidationError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    malformed = 0
    alerts = []
    for line_no, line in enumerate(payload.lines, 1):
        event = parser.parse(line, line_no)
        if event is None:
            malformed += 1
            continue
        alerts.extend(detector.process_event(event))
    return {"rule_id": rule_id, "matched": bool(alerts), "malformed_lines": malformed, "alerts": [asdict(alert) for alert in alerts]}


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
