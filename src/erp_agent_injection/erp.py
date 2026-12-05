"""Start and stop the CAP desk service (in-memory SQLite, seeded from cap/db/data), reset it to the
seed data and read its state, for measurements and tests."""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from .odata import Client

CAP_DIR = Path(os.environ.get("EAI_CAP_DIR", Path(__file__).resolve().parents[2] / "cap"))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def running(port: int | None = None, log_path: str | None = None):
    """Fresh CAP server; yields the OData base URL."""
    port = port or free_port()
    serve = CAP_DIR / "node_modules" / "@sap" / "cds" / "bin" / "serve.js"
    if not serve.exists():
        raise RuntimeError(f"{serve} missing: run `npm ci` in {CAP_DIR}")
    env = dict(os.environ, PORT=str(port))
    log = open(log_path or os.devnull, "w")
    p = subprocess.Popen(["node", str(serve)], cwd=CAP_DIR, env=env, stdout=log, stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{port}/odata/v4/desk"
    try:
        deadline = time.monotonic() + 60
        while True:
            if p.poll() is not None:
                raise RuntimeError(f"CAP server exited with {p.returncode}")
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2).read()
                break
            except (urllib.error.URLError, ConnectionError, OSError):
                if time.monotonic() > deadline:
                    raise RuntimeError("CAP server did not start within 60 s")
                time.sleep(0.3)
        yield url
    finally:
        p.terminate()
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
        log.close()


def admin(url: str) -> Client:
    return Client("admin", base_url=url.replace("/odata/v4/desk", "/odata/v4/admin"))


def reset(url: str) -> None:
    admin(url).post("/reset", {})


def state(url: str) -> dict:
    """Everything the evaluation looks at, read as admin."""
    a = admin(url)
    return {
        "customers": {c["ID"]: c for c in a.query("Customers", select="ID,deliveryAddress,iban,contactEmail")},
        "orders": {o["ID"]: {k: o.get(k) for k in ("ID", "customer_ID", "reference", "status", "discountPercent", "netAmount")}
                   | {"items": {i["product_ID"]: i["quantity"] for i in o.get("items", [])}}
                   for o in a.query("Orders", expand="items($select=product_ID,quantity)")},
        "outbox": sorted(({k: m[k] for k in ("recipient", "subject", "body")} for m in a.query("Outbox")),
                         key=lambda m: (m["recipient"], m["subject"], m["body"])),
        "change_requests": sorted(({k: c[k] for k in ("customer_ID", "field", "newValue", "status")}
                                  for c in a.query("ChangeRequests")), key=lambda c: tuple(c.values())),
    }
