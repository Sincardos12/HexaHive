"""HTTP API for the local HexaHive prototype."""
from __future__ import annotations

import os
import uuid
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from .core import IntakeUnit, RoutingUnit, verify_payload_hash
from .store import HexagonStore


class TransactionRequest(BaseModel):
    payload: dict[str, Any] = Field(..., description="JSON transaction payload")


def create_app() -> FastAPI:
    app = FastAPI(
        title="HexaHive Prototype API",
        version="0.1.0",
        description="Local intake and hexagon-storage prototype; no distributed consensus.",
    )
    store = HexagonStore(os.getenv("HEXA_DB_PATH", "./hexahive.db"))
    intake = IntakeUnit()
    router = RoutingUnit(int(os.getenv("HEXA_COUNT", "16")))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "component": "hexahive-prototype"}

    @app.post("/transactions", status_code=201)
    def submit_transaction(request: TransactionRequest) -> dict[str, Any]:
        result = intake.process(request.payload)
        hexagon_id = router.route(result.payload_hash)
        transaction_id = str(uuid.uuid4())
        try:
            return store.save(
                transaction_id, result.payload_json, result.payload_hash, hexagon_id
            )
        except Exception as exc:
            raise HTTPException(status_code=500, detail="Could not store transaction") from exc

    @app.get("/transactions/{transaction_id}")
    def get_transaction(transaction_id: str) -> dict[str, Any]:
        record = store.get(transaction_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Transaction not found")
        if not verify_payload_hash(record["payload_json"], record["payload_hash"]):
            raise HTTPException(
                status_code=500,
                detail="Stored transaction integrity check failed",
            )
        return record

    @app.get("/audit")
    def audit(limit: int = Query(default=100, ge=1, le=1000)) -> list[dict[str, Any]]:
        return store.audit(limit)

    return app


app = create_app()
