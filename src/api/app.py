import asyncio
import csv
import hashlib
import hmac
import io
import logging
import secrets
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Request, HTTPException, Depends, Query
from fastapi.responses import JSONResponse, Response, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from prometheus_client import Counter, generate_latest, CONTENT_TYPE_LATEST
from src.common.config import Settings, ROOT
from src.common.contracts import (
    ActionRequest,
    AllowlistRequest,
    Feedback,
    FeatureWindow,
    Policy,
    utcnow,
)
from src.storage.repository import Repository
from src.mitigation.pfsense_client import DemoFirewall, PfSenseClient
from src.mitigation.service import ProtectionService, parse_time
from .demo import seed, traffic_point, SOURCES, KINDS

LOG = logging.getLogger("guard")
EVENTS = Counter("guard_events_processed_total", "Events persisted")
ERRORS = Counter("guard_processing_errors_total", "Processing errors")


class Login(BaseModel):
    username: str
    password: str


class Preferences(BaseModel):
    refresh_seconds: int = Field(default=5, ge=2, le=60)
    notifications_enabled: bool = False
    notification_channel: Literal["in_app"] = "in_app"
    appliance_name: str = Field(default="pfSense gateway", min_length=1, max_length=80)


class TrainingRequest(BaseModel):
    algorithm: str = Field(
        default="isolation_forest",
        pattern="^(isolation_forest|one_class_svm|ensemble)$",
    )
    interface: str = "WAN"
    sensor: str = "pfsense"


class WindowLabel(BaseModel):
    label: str = Field(pattern="^(normal|attack)$")


class InterfaceRequest(BaseModel):
    name: str = Field(pattern="^[A-Za-z0-9_.-]{1,20}$")
    address: str = ""
    description: str = Field(default="", max_length=150)


class Rejection(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


def create_app(config: Settings | None = None):
    cfg = config or Settings()
    if cfg.mode not in ("demo", "live"):
        raise ValueError("GUARD_MODE must be demo or live")
    repo = Repository(cfg.database_url)
    firewall = DemoFirewall() if cfg.mode == "demo" else PfSenseClient(cfg)
    protection = ProtectionService(repo, firewall, cfg)
    tasks = []
    runtime = {
        "collector": None,
        "models": None,
        "last_packet": None,
        "model_error": None,
        "training": False,
        "firewall_health": {"connected": False, "detail": "Connecting…"},
        "ticks": 60,
        "last_score": None,
        "drift": {
            "drift_detected": False,
            "retraining_eligible": False,
            "method": "initializing",
            "cooldown_seconds": 3600,
        },
        "drift_monitor": None,
    }
    packet_windows = defaultdict(list)
    live_counters = {}

    async def own(collection):
        return [
            row
            for row in await repo.list(collection)
            if row.get("mode", cfg.mode) == cfg.mode
        ]

    async def on_event(event):
        if str(event.mode) != cfg.mode:
            return
        if await repo.get("events", event.id):
            return
        if event.event_type == "packet":
            stamp = event.timestamp.timestamp()
            packet_windows[(event.sensor, event.interface, int(stamp // 5) * 5)].append(
                event.payload
            )
            runtime["last_packet"] = utcnow().isoformat()
        if event.event_type == "alert":
            alert = event.payload.get("alert", {})
            signature = alert.get("signature", "IPv6 alert")
            category = str(alert.get("category", ""))
            if any(
                term in (signature + " " + category).lower()
                for term in ("flood", "ddos", "denial", "exhaustion", "amplification")
            ):
                await repo.put(
                    "alerts",
                    {
                        "id": event.id,
                        "timestamp": event.timestamp.isoformat(),
                        "src_ip": event.src_ip or "Unknown",
                        "dest_ip": event.dest_ip or "Unknown",
                        "interface": event.interface,
                        "severity": {1: "critical", 2: "high", 3: "medium"}.get(
                            alert.get("severity"), "low"
                        ),
                        "signature": signature,
                        "sid": str(alert.get("signature_id", "")),
                        "protocol": event.payload.get("proto", "IPv6"),
                        "packets": 0,
                        "disposition": "new",
                        "origin": "Suricata",
                        "mode": cfg.mode,
                    },
                )
        if event.event_type == "stats":
            decoder = event.payload.get("stats", {}).get("decoder", {})
            # IPv6 counter provides packet rate only; total decoder bytes are not IPv6-specific.
            count = decoder.get("ipv6")
            prev = live_counters.get(event.sensor)
            if isinstance(count, (int, float)):
                if prev and count >= prev[1] and event.timestamp.timestamp() > prev[0]:
                    pps = (count - prev[1]) / (event.timestamp.timestamp() - prev[0])
                    await repo.put(
                        "traffic",
                        {
                            "id": event.id,
                            "timestamp": event.timestamp.isoformat(),
                            "pps": pps,
                            "bps": None,
                            "score": runtime["last_score"],
                            "blocked": None,
                            "mode": cfg.mode,
                        },
                    )
                live_counters[event.sensor] = (event.timestamp.timestamp(), count)
        await repo.put("events", event.model_dump(mode="json"))
        EVENTS.inc()

    async def score_window(
        window, kind="IPv6 traffic anomaly", source=None, attributed=False
    ):
        models = runtime["models"]
        active = next((m for m in models.list_models() if m["state"] == "active"), None)
        if (
            not active
            or not window.complete
            or window.profile != active["profile"]
            or window.interface != active.get("interface", "WAN")
            or window.sensor != active.get("sensor", "pfsense")
            or str(window.mode) != active.get("training_mode", cfg.mode)
        ):
            return None
        result = await asyncio.to_thread(models.score, window.features)
        if not result.get("complete") or result.get("score") is None:
            return None
        runtime["last_score"] = result["score"]
        runtime["drift"] = {
            **runtime["drift_monitor"].update(result["score"]),
            "cooldown_seconds": 3600,
        }
        if runtime["drift"]["retraining_eligible"] and not runtime["training"]:
            runtime["drift_monitor"].mark_retrained()
            try:
                await train(
                    TrainingRequest(
                        algorithm=active["algorithm"],
                        interface=window.interface,
                        sensor=window.sensor,
                    ),
                    {"username": "drift-worker", "role": "admin"},
                )
            except HTTPException as exc:
                await repo.audit(
                    "drift-worker", "Drift review required", str(exc.detail), cfg.mode
                )
        policy = await protection.policy()
        if result["score"] < policy.threshold:
            if source:
                await protection.consider(
                    {
                        "src_ip": source,
                        "interface": window.interface,
                        "timestamp": window.end.isoformat(),
                        "score": result["score"],
                        "mode": cfg.mode,
                    }
                )
            return result["score"]
        anomaly = {
            "id": window.id,
            "timestamp": window.end.isoformat(),
            "src_ip": source,
            "interface": window.interface,
            "score": result["score"],
            "model_id": result["model_id"],
            "kind": kind,
            "disposition": "new",
            "complete": window.complete,
            "source_attributed": attributed,
            "features": result["features"],
            "explanation_method": result.get(
                "explanation_method", "baseline deviation"
            ),
            "mode": cfg.mode,
        }
        await repo.put("anomalies", anomaly)
        await protection.consider(anomaly)
        from src.notifications.service import notify

        try:
            await notify(repo, anomaly)
        except Exception as exc:
            await repo.audit(
                "notifications", "Inbox write failed", type(exc).__name__, cfg.mode
            )
        return result["score"]

    async def tick():
        from src.common.contracts import FeatureWindow
        from src.ml.service import demo_features
        from src.features.extractor import aggregate_packets

        while True:
            cycle_started = asyncio.get_running_loop().time()
            try:
                await protection.expire()
                if cfg.mode == "demo":
                    i = runtime["ticks"]
                    runtime["ticks"] += 1
                    now = utcnow()
                    point = traffic_point(i, now)
                    attack = i % 18 < 6
                    values = demo_features(attack=attack, seed=i)
                    window = FeatureWindow(
                        id=f"demo-window-{uuid.uuid4()}",
                        start=now - timedelta(seconds=5),
                        end=now,
                        features=values,
                        label="attack" if attack else "normal",
                        mode="demo",
                    )
                    await repo.put("windows", window.model_dump(mode="json"))
                    point["score"] = await score_window(
                        window, KINDS[(i // 18) % 6], SOURCES[(i // 18) % 6], attack
                    )
                    await repo.put("traffic", point)
                else:
                    runtime["ticks"] += 1
                    for key in list(packet_windows):
                        sensor, interface, start = key
                        if start + 7 > utcnow().timestamp():
                            continue
                        records = packet_windows.pop(key)
                        window = aggregate_packets(
                            records,
                            datetime.fromtimestamp(start, timezone.utc),
                            interface,
                        )
                        window.sensor = sensor
                        window.id = f"{sensor}:{window.id}"
                        await repo.put("windows", window.model_dump(mode="json"))
                        if window.complete:
                            await repo.put(
                                "traffic",
                                {
                                    "id": window.id,
                                    "timestamp": window.end.isoformat(),
                                    "pps": window.features["packet_count"] / 5,
                                    "bps": window.features["byte_count"] * 8 / 5,
                                    "score": None,
                                    "blocked": None,
                                    "mode": cfg.mode,
                                },
                            )
                            sources = sorted(
                                window.sources,
                                key=lambda s: s.get(
                                    "packet_count", s.get("packets", 0)
                                ),
                                reverse=True,
                            )
                            source = sources[0].get("src_ip") if sources else None
                            evidence = any(
                                a["src_ip"] == source
                                and a["interface"] == interface
                                and abs(
                                    (
                                        parse_time(a["timestamp"]) - window.end
                                    ).total_seconds()
                                )
                                < 15
                                for a in await own("alerts")
                            )
                            score = await score_window(
                                window, source=source, attributed=evidence
                            )
                            await repo.put(
                                "traffic",
                                {
                                    "id": window.id,
                                    "timestamp": window.end.isoformat(),
                                    "pps": window.features["packet_count"] / 5,
                                    "bps": window.features["byte_count"] * 8 / 5,
                                    "score": score,
                                    "blocked": None,
                                    "mode": cfg.mode,
                                },
                            )
                if runtime["ticks"] % 12 == 0 or cfg.mode == "live":
                    runtime["firewall_health"] = await firewall.health()
                if runtime["ticks"] % 120 == 0:
                    await repo.retain()
            except asyncio.CancelledError:
                raise
            except Exception:
                LOG.exception("Processing cycle failed")
                ERRORS.inc()
            await asyncio.sleep(
                max(0.1, 5 - (asyncio.get_running_loop().time() - cycle_started))
            )

    @asynccontextmanager
    async def lifespan(app):
        if cfg.mode == "live" and len(cfg.admin_password) < 12:
            raise RuntimeError(
                "Set GUARD_ADMIN_PASSWORD to at least 12 characters for live mode"
            )
        Path("data").mkdir(exist_ok=True)
        await repo.initialize()
        from src.ml.service import ModelService
        from src.ml.drift import DriftMonitor

        models = ModelService(Path("data/models") / cfg.mode)
        runtime["models"] = models
        runtime["drift_monitor"] = DriftMonitor()
        if cfg.mode == "demo":
            if not models.list_models():
                await asyncio.to_thread(models.train_demo)
            await seed(repo, models, firewall)
        else:
            from src.collector.service import CollectorService

            collector = CollectorService(cfg, on_event)
            runtime["collector"] = collector
            await collector.start()
        selected = next(
            (m for m in models.list_models() if m["state"] == "active"), None
        )
        if selected:
            runtime["drift_monitor"].mark_retrained(parse_time(selected["created_at"]))
        runtime["firewall_health"] = await firewall.health()
        tasks.append(asyncio.create_task(tick()))
        app.state.repo = repo
        app.state.protection = protection
        app.state.runtime = runtime
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if runtime["collector"]:
                await runtime["collector"].stop()
            if hasattr(firewall, "close"):
                await firewall.close()
            await repo.close()

    app = FastAPI(title="IPv6 Guard API", version="0.1.0", lifespan=lifespan)

    @app.middleware("http")
    async def safety_headers(request, call_next):
        origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD", "OPTIONS") and origin:
            allowed = {str(request.base_url).rstrip("/")}
            if cfg.mode == "demo":
                allowed.update({"http://127.0.0.1:5173", "http://localhost:5173"})
            if origin not in allowed:
                return JSONResponse(
                    {"detail": "Cross-origin mutation rejected"}, status_code=403
                )
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.url.path.startswith("/api"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(ValueError)
    async def value_error(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=400)

    async def admin(request: Request):
        if cfg.mode == "demo":
            return {"username": "demo-admin", "role": "admin"}
        token = request.cookies.get("guard_session", "")
        session = (
            await repo.get("sessions", hashlib.sha256(token.encode()).hexdigest())
            if token
            else None
        )
        if (
            not session
            or session.get("mode") != cfg.mode
            or session.get("role") != "admin"
            or session.get("username") != cfg.admin_username
            or parse_time(session["expires_at"]) < utcnow()
        ):
            raise HTTPException(401, "Sign in to continue")
        return {"username": session["username"], "role": "admin"}

    login_attempts = {}

    @app.post("/api/v1/auth/login")
    async def login(body: Login, request: Request):
        peer = request.client.host if request.client else "unknown"
        tries, started = login_attempts.get(peer, (0, utcnow()))
        if (utcnow() - started).total_seconds() > 60:
            tries, started = 0, utcnow()
        if tries >= 10:
            raise HTTPException(429, "Too many attempts. Try again in one minute.")
        if (
            body.username != cfg.admin_username
            or not cfg.admin_password
            or not hmac.compare_digest(body.password, cfg.admin_password)
        ):
            login_attempts[peer] = (tries + 1, started)
            raise HTTPException(401, "Invalid username or password")
        token = secrets.token_urlsafe(32)
        await repo.put(
            "sessions",
            {
                "id": hashlib.sha256(token.encode()).hexdigest(),
                "username": body.username,
                "role": "admin",
                "expires_at": (utcnow() + timedelta(hours=8)).isoformat(),
                "mode": cfg.mode,
            },
        )
        result = JSONResponse({"username": body.username, "role": "admin"})
        result.set_cookie(
            "guard_session",
            token,
            httponly=True,
            secure=cfg.secure_cookies,
            samesite="strict",
            max_age=28800,
        )
        return result

    @app.post("/api/v1/auth/logout")
    async def logout(request: Request):
        token = request.cookies.get("guard_session", "")
        if token:
            await repo.remove("sessions", hashlib.sha256(token.encode()).hexdigest())
        result = JSONResponse({"ok": True})
        result.delete_cookie("guard_session")
        return result

    @app.get("/health/live")
    async def live():
        return {"status": "ok", "mode": cfg.mode}

    @app.get("/health/ready")
    async def ready():
        await repo.config("policy:" + cfg.mode)
        return {
            "status": "ready",
            "mode": cfg.mode,
            "firewall_connected": runtime["firewall_health"].get("connected", False),
        }

    @app.get("/metrics")
    async def metrics(identity=Depends(admin)):
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    async def get_snapshot(identity):
        names = [
            "traffic",
            "alerts",
            "anomalies",
            "actions",
            "allowlist",
            "interfaces",
            "audit",
            "jobs",
            "notifications",
        ]
        values = await asyncio.gather(*(own(name) for name in names))
        state = dict(zip(names, values))
        state["traffic"] = sorted(
            [
                p
                for p in state["traffic"]
                if parse_time(p["timestamp"]) >= utcnow() - timedelta(minutes=5)
            ],
            key=lambda x: x["timestamp"],
        )[-60:]
        for collection in ["alerts", "anomalies", "actions", "audit", "notifications"]:
            state[collection].sort(
                key=lambda x: x.get("timestamp", x.get("created_at", "")), reverse=True
            )
        preferences = Preferences.model_validate(
            await repo.config("settings:" + cfg.mode, {})
        ).model_dump()
        model_list = runtime["models"].list_models()
        collector = runtime["collector"].status() if runtime["collector"] else {}
        fresh = cfg.mode == "demo" or bool(
            collector.get("last_event")
            and 0
            <= (utcnow() - parse_time(collector["last_event"])).total_seconds()
            < cfg.telemetry_stale_seconds
            and not collector.get("error")
        )
        active = next((m for m in model_list if m["state"] == "active"), None)
        health = [
            {
                "name": "Suricata",
                "status": "simulated"
                if cfg.mode == "demo"
                else ("healthy" if fresh else "unavailable"),
                "detail": "Fixture replay"
                if cfg.mode == "demo"
                else "EVE reception; sensor process not independently verified",
            },
            {
                "name": "Telemetry",
                "status": "simulated"
                if cfg.mode == "demo"
                else ("healthy" if fresh else "stale"),
                "detail": "Synthetic IPv6 traffic"
                if cfg.mode == "demo"
                else (
                    collector.get("error") or "Waiting for EVE or packet metadata"
                    if not fresh
                    else "Receiving telemetry"
                ),
            },
            {
                "name": "ML engine",
                "status": "healthy" if active else "unavailable",
                "detail": active["name"]
                if active
                else "Train and activate a compatible model",
            },
            {
                "name": "pfSense API",
                "status": "simulated"
                if cfg.mode == "demo"
                else (
                    "healthy"
                    if runtime["firewall_health"].get("connected")
                    else "unavailable"
                ),
                "detail": runtime["firewall_health"].get("detail", "Not configured"),
            },
        ]
        readiness = []
        if cfg.mode == "live":
            if not cfg.pfsense_commissioned:
                readiness.append("Commission the dedicated ingress rule and alias")
            if not runtime["firewall_health"].get("connected"):
                readiness.append("Connect the pfSense API")
            if not active:
                readiness.append("Activate a validated live model")
            if not fresh:
                readiness.append("Connect fresh telemetry")
            if (
                not runtime["last_packet"]
                or (utcnow() - parse_time(runtime["last_packet"])).total_seconds()
                > cfg.telemetry_stale_seconds
            ):
                readiness.append("Connect complete, current packet metadata")
            policy = await protection.policy()
            if not set(policy.protected_prefixes) - {
                "fe80::/10",
                "ff00::/8",
                "::1/128",
            }:
                readiness.append(
                    "Configure management, gateway, DNS and NTP protection prefixes"
                )
            if not cfg.independent_expiry_verified:
                readiness.append(
                    "Verify independent firewall expiry before enabling Auto"
                )
        return {
            **state,
            "mode": cfg.mode,
            "now": utcnow().isoformat(),
            "policy": (await protection.policy()).model_dump(),
            "settings": preferences,
            "models": model_list,
            "health": health,
            "user": identity,
            "readiness": readiness,
            "drift": runtime["drift"],
        }

    @app.get("/api/v1/snapshot")
    async def snapshot(identity=Depends(admin)):
        return await get_snapshot(identity)

    @app.get("/api/v1/system/status")
    async def system_status(identity=Depends(admin)):
        state = await get_snapshot(identity)
        return {k: state[k] for k in ("mode", "health", "readiness", "user")}

    @app.get("/api/v1/monitoring/{resource}")
    async def monitoring(
        resource: str,
        search: str = "",
        severity: str = "",
        page: int = Query(1, ge=1),
        limit: int = Query(50, ge=1, le=200),
        identity=Depends(admin),
    ):
        state = await get_snapshot(identity)
        if resource == "overview":
            return state
        if resource not in ("traffic", "alerts", "interfaces"):
            raise HTTPException(404, "Resource not found")
        rows = state[resource]
        if search:
            rows = [r for r in rows if search.lower() in str(r).lower()]
        if severity:
            rows = [r for r in rows if r.get("severity") == severity]
        return {
            "items": rows[(page - 1) * limit : page * limit],
            "total": len(rows),
            "page": page,
        }

    @app.post("/api/v1/monitoring/interfaces")
    async def add_interface(body: InterfaceRequest, identity=Depends(admin)):
        from ipaddress import IPv6Interface

        if body.address:
            IPv6Interface(body.address)
        row = {
            **body.model_dump(),
            "id": body.name.lower(),
            "status": "configured",
            "blocking": "Not commissioned",
            "pattern": "Unknown",
            "mode": cfg.mode,
        }
        await repo.put("interfaces", row)
        await repo.audit(
            identity["username"], "Interface registered", body.name, cfg.mode
        )
        return row

    @app.patch("/api/v1/system/settings")
    async def preferences(body: Preferences, identity=Depends(admin)):
        await repo.set_config("settings:" + cfg.mode, body.model_dump())
        await repo.audit(
            identity["username"],
            "Settings updated",
            "Display and notification preferences",
            cfg.mode,
        )
        return body

    @app.post("/api/v1/system/test-connection")
    async def test_connection(identity=Depends(admin)):
        runtime["firewall_health"] = await firewall.health()
        return runtime["firewall_health"]

    @app.post("/api/v1/notifications/{identifier}/read")
    async def read_notification(identifier: str, identity=Depends(admin)):
        notification = await repo.get("notifications", identifier)
        if not notification or notification.get("mode") != cfg.mode:
            raise HTTPException(404, "Notification not found")
        if notification.get("read_at") is None:
            notification["read_at"] = utcnow().isoformat()
            await repo.put("notifications", notification)
        return notification

    @app.patch("/api/v1/protection/policy")
    async def update_policy(body: Policy, identity=Depends(admin)):
        if body.mode == "auto" and cfg.mode == "live":
            state = await get_snapshot(identity)
            if state["readiness"]:
                raise HTTPException(409, "; ".join(state["readiness"]))
        await repo.set_config("policy:" + cfg.mode, body.model_dump())
        await repo.audit(
            identity["username"],
            "Protection policy updated",
            f"{body.mode} · " + ("paused" if body.paused else "enabled"),
            cfg.mode,
        )
        return body

    @app.post("/api/v1/protection/actions", status_code=201)
    async def propose(body: ActionRequest, identity=Depends(admin)):
        return await protection.propose(body, identity["username"])

    @app.post("/api/v1/protection/actions/{identifier}/approve")
    async def approve(identifier: str, identity=Depends(admin)):
        return await protection.approve(identifier, identity["username"])

    @app.post("/api/v1/protection/actions/{identifier}/revoke")
    async def revoke(identifier: str, identity=Depends(admin)):
        return await protection.revoke(identifier, identity["username"])

    @app.post("/api/v1/protection/actions/{identifier}/reject")
    async def reject(identifier: str, body: Rejection, identity=Depends(admin)):
        action = await repo.get("actions", identifier)
        if (
            not action
            or action["mode"] != cfg.mode
            or action["state"] != "awaiting_approval"
        ):
            raise HTTPException(409, "Action is not awaiting approval")
        action.update(state="rejected", error=body.reason)
        await repo.put("actions", action)
        await repo.audit(identity["username"], "Action rejected", body.reason, cfg.mode)
        return action

    @app.post("/api/v1/protection/allowlist", status_code=201)
    async def allowlist(body: AllowlistRequest, identity=Depends(admin)):
        entry = {
            "id": str(uuid.uuid4()),
            "network": body.network,
            "reason": body.reason,
            "created_at": utcnow().isoformat(),
            "expires_at": (utcnow() + timedelta(hours=body.hours)).isoformat()
            if body.hours
            else None,
            "mode": cfg.mode,
        }
        await repo.put("allowlist", entry)
        await repo.audit(
            identity["username"], "Allowlist entry added", body.network, cfg.mode
        )
        return entry

    @app.delete("/api/v1/protection/allowlist/{identifier}")
    async def remove_allowlist(identifier: str, identity=Depends(admin)):
        entry = await repo.get("allowlist", identifier)
        if not entry or entry["mode"] != cfg.mode:
            raise HTTPException(404, "Entry not found")
        await repo.remove("allowlist", identifier)
        await repo.audit(
            identity["username"], "Allowlist entry removed", entry["network"], cfg.mode
        )
        return {"ok": True}

    @app.post("/api/v1/{collection}/{identifier}/feedback")
    async def feedback(
        collection: str, identifier: str, body: Feedback, identity=Depends(admin)
    ):
        if collection not in ("alerts", "anomalies"):
            raise HTTPException(404, "Not found")
        record = await repo.get(collection, identifier)
        if not record or record.get("mode") != cfg.mode:
            raise HTTPException(404, "Not found")
        record["disposition"] = body.disposition
        await repo.put(collection, record)
        await repo.audit(
            identity["username"],
            "Detection feedback",
            f"{identifier}: {body.disposition}",
            cfg.mode,
        )
        return record

    @app.get("/api/v1/ml/models")
    async def model_list(identity=Depends(admin)):
        return runtime["models"].list_models()

    @app.post("/api/v1/ml/models/{identifier}/activate")
    async def activate(identifier: str, identity=Depends(admin)):
        candidate = next(
            (m for m in runtime["models"].list_models() if m["id"] == identifier), None
        )
        if not candidate or candidate.get("training_mode") != cfg.mode:
            raise HTTPException(
                400, "Model training mode does not match the deployment"
            )
        result = await asyncio.to_thread(runtime["models"].activate, identifier)
        runtime["drift_monitor"].mark_retrained()
        await repo.audit(identity["username"], "Model activated", identifier, cfg.mode)
        return result

    @app.post("/api/v1/ml/training", status_code=202)
    async def train(body: TrainingRequest, identity=Depends(admin)):
        if runtime["training"]:
            raise HTTPException(409, "A training job is already running")
        windows = (
            [
                w
                for w in await repo.list("windows", limit=None)
                if w.get("mode") == cfg.mode
                and w["interface"] == body.interface
                and w.get("sensor") == body.sensor
                and w.get("complete")
                and w.get("label") in ("normal", "attack")
            ]
            if cfg.mode == "live"
            else []
        )
        if cfg.mode == "live" and not any(w.get("label") == "normal" for w in windows):
            raise HTTPException(
                409, "Import curated normal windows before live training"
            )
        job = {
            "id": str(uuid.uuid4()),
            "state": "running",
            "algorithm": body.algorithm,
            "mode": cfg.mode,
            "timestamp": utcnow().isoformat(),
        }
        await repo.put("jobs", job)
        runtime["training"] = True

        async def work():
            try:
                if cfg.mode == "demo":
                    result = await asyncio.to_thread(
                        runtime["models"].train_demo, body.algorithm
                    )
                else:
                    result = await asyncio.to_thread(
                        runtime["models"].train_windows, windows, body.algorithm
                    )
                job.update(state="completed", model_id=result["id"])
                runtime["drift_monitor"].mark_retrained()
                await repo.audit(
                    identity["username"],
                    "Model training completed",
                    result["id"],
                    cfg.mode,
                )
            except Exception as exc:
                job.update(state="failed", error=str(exc))
            finally:
                runtime["training"] = False
                await repo.put("jobs", job)

        tasks.append(asyncio.create_task(work()))
        return job

    @app.get("/api/v1/ml/windows")
    async def windows(identity=Depends(admin)):
        return await own("windows")

    @app.post("/api/v1/ml/windows/import", status_code=201)
    async def import_windows(body: list[FeatureWindow], identity=Depends(admin)):
        import math
        from src.features.extractor import FEATURE_NAMES

        if len(body) > 10000:
            raise HTTPException(413, "Import at most 10000 windows per request")
        for window in body:
            if (
                window.profile != "packet-v1"
                or set(window.features) != set(FEATURE_NAMES)
                or any(
                    value is None or not math.isfinite(value) or value < 0
                    for value in window.features.values()
                )
            ):
                raise HTTPException(
                    400,
                    "Import a complete, finite, nonnegative packet-v1 feature vector",
                )
            if str(window.mode) != cfg.mode:
                raise HTTPException(400, "Window mode does not match deployment mode")
            if not window.complete:
                raise HTTPException(
                    400, "Incomplete windows cannot be imported as training data"
                )
        for window in body:
            await repo.put("windows", window.model_dump(mode="json"))
        await repo.audit(
            identity["username"], "Training windows imported", str(len(body)), cfg.mode
        )
        return {"imported": len(body)}

    @app.patch("/api/v1/ml/windows/{identifier}/label")
    async def label_window(identifier: str, body: WindowLabel, identity=Depends(admin)):
        window = await repo.get("windows", identifier)
        if not window or window.get("mode") != cfg.mode:
            raise HTTPException(404, "Window not found")
        window["label"] = body.label
        await repo.put("windows", window)
        await repo.audit(
            identity["username"],
            "Window labeled",
            f"{identifier}: {body.label}",
            cfg.mode,
        )
        return window

    @app.get("/api/v1/reports/{format}")
    async def report(
        format: str,
        search: str = "",
        severity: str = "",
        hours: int = Query(24, ge=1, le=2160),
        identity=Depends(admin),
    ):
        cutoff = utcnow() - timedelta(hours=hours)
        alerts = [
            a
            for a in await own("alerts")
            if parse_time(a["timestamp"]) >= cutoff
            and (not search or search.lower() in str(a).lower())
            and (not severity or a["severity"] == severity)
        ]
        fields = [
            "timestamp",
            "severity",
            "src_ip",
            "dest_ip",
            "signature",
            "interface",
            "disposition",
            "mode",
        ]
        if format == "csv":
            stream = io.StringIO()
            writer = csv.writer(stream)
            writer.writerow(fields)
            for row in alerts:
                writer.writerow(
                    [
                        ("'" + str(row.get(f, "")))
                        if str(row.get(f, "")).startswith(("=", "+", "-", "@"))
                        else row.get(f, "")
                        for f in fields
                    ]
                )
            return Response(
                stream.getvalue(),
                media_type="text/csv",
                headers={
                    "Content-Disposition": 'attachment; filename="ipv6-threats.csv"'
                },
            )
        if format == "pdf":
            from reportlab.lib.pagesizes import A4, landscape
            from reportlab.pdfgen import canvas

            stream = io.BytesIO()
            doc = canvas.Canvas(stream, pagesize=landscape(A4))
            doc.setTitle("IPv6 Guard threat report")
            y = 550
            doc.setFont("Helvetica-Bold", 17)
            doc.drawString(35, y, "IPv6 Guard | Threat report")
            y -= 26
            doc.setFont("Helvetica", 9)
            doc.drawString(
                35,
                y,
                f"Mode: {cfg.mode.upper()} | UTC: {utcnow().isoformat()} | Last {hours} hours | {len(alerts)} results",
            )
            y -= 30
            for alert in alerts:
                if y < 50:
                    doc.showPage()
                    y = 550
                    doc.setFont("Helvetica", 9)
                doc.drawString(
                    35,
                    y,
                    f"{alert['timestamp'][:19]}  {alert['severity'].upper()}  {alert['src_ip']}",
                )
                y -= 15
                doc.drawString(35, y, alert["signature"][:115])
                y -= 23
            doc.save()
            return Response(
                stream.getvalue(),
                media_type="application/pdf",
                headers={
                    "Content-Disposition": 'attachment; filename="ipv6-threats.pdf"'
                },
            )
        raise HTTPException(404, "Choose csv or pdf")

    dist = ROOT / "frontend" / "dist"
    if (dist / "assets").exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def frontend(path: str):
        if path.startswith(("api/", "health/")):
            raise HTTPException(404, "Not found")
        if (dist / "index.html").exists():
            return FileResponse(dist / "index.html")
        return JSONResponse(
            {
                "message": "Run the frontend dev server on port 5173, or npm run build in frontend."
            }
        )

    return app


app = create_app()
