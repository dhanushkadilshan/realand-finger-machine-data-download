"""Local API: machine list, and an Excel download of one machine's punches."""

from __future__ import annotations

import ipaddress
import json
import re
import threading
import uuid
from datetime import date
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator

from excel_export import build_workbook
from reader import DeviceError, fetch_attendance

DATA_PATH = Path(__file__).resolve().parent / "data" / "machines.json"
_lock = threading.Lock()

app = FastAPI(title="Realand attendance download")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition", "X-Record-Count"],
)


class MachineIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    ip: str
    port: int = Field(default=5005, ge=1, le=65535)
    machine_no: int = Field(default=1, ge=1, le=9999)
    password: int = Field(default=0, ge=0, le=999999)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        name = value.strip()
        if not name:
            raise ValueError("Enter a machine name")
        return name

    @field_validator("ip")
    @classmethod
    def clean_ip(cls, value: str) -> str:
        text = value.strip()
        try:
            ipaddress.IPv4Address(text)
        except ipaddress.AddressValueError as exc:
            raise ValueError("Enter a valid IPv4 address, for example 192.168.1.224") from exc
        return text


def _load() -> list[dict]:
    if not DATA_PATH.exists():
        return []
    try:
        data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=500, detail="The machine list file is damaged.") from exc
    if not isinstance(data, list):
        raise HTTPException(status_code=500, detail="The machine list file is damaged.")
    return data


def _save(machines: list[dict]) -> None:
    DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = DATA_PATH.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(machines, indent=2), encoding="utf-8")
    temporary.replace(DATA_PATH)


def _find(machines: list[dict], machine_id: str) -> dict:
    for machine in machines:
        if machine.get("id") == machine_id:
            return machine
    raise HTTPException(status_code=404, detail="That machine is not in the list.")


def _filename(name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", name).strip("_") or "machine"
    return f"attendance_{safe}_{date.today():%Y%m%d}.xlsx"


@app.get("/api/machines")
def list_machines() -> list[dict]:
    with _lock:
        return _load()


@app.post("/api/machines", status_code=201)
def add_machine(body: MachineIn) -> dict:
    machine = {
        "id": uuid.uuid4().hex[:12],
        "name": body.name,
        "ip": body.ip,
        "port": body.port,
        "machine_no": body.machine_no,
        "password": body.password,
    }
    with _lock:
        machines = _load()
        if any(item.get("ip") == body.ip and item.get("port") == body.port for item in machines):
            raise HTTPException(
                status_code=409,
                detail=f"{body.ip}:{body.port} is already in the list.",
            )
        machines.append(machine)
        _save(machines)
    return machine


@app.delete("/api/machines/{machine_id}", status_code=204)
def delete_machine(machine_id: str) -> Response:
    with _lock:
        machines = _load()
        _find(machines, machine_id)
        _save([item for item in machines if item.get("id") != machine_id])
    return Response(status_code=204)


@app.get("/api/attendance/{machine_id}")
def download_attendance(machine_id: str) -> Response:
    with _lock:
        machine = dict(_find(_load(), machine_id))

    try:
        punches = fetch_attendance(
            ip=machine["ip"],
            port=int(machine.get("port") or 5005),
            machine_no=int(machine.get("machine_no") or 1),
            password=int(machine.get("password") or 0),
        )
    except DeviceError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Could not read attendance from {machine['ip']}. {exc}",
        ) from exc

    filename = _filename(machine["name"])
    content = build_workbook(machine["name"], machine["ip"], punches)
    return Response(
        content=content,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Record-Count": str(len(punches)),
        },
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
