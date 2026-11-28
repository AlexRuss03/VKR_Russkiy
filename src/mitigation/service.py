import asyncio
from datetime import datetime, timedelta
from ipaddress import IPv6Address, IPv6Network
from src.common.contracts import Policy, utcnow
from .pfsense_client import FirewallError


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class ProtectionService:
    def __init__(self, repository, firewall, settings):
        self.repo, self.firewall, self.settings = repository, firewall, settings
        self.lock = asyncio.Lock()
        self.streaks = {}

    async def policy(self):
        return Policy(**(await self.repo.config("policy:" + self.settings.mode, {})))

    async def validate(
        self, target, interface, *, automatic=False, ignore_action_id=None
    ):
        policy = await self.policy()
        address = IPv6Address(target)
        if interface != policy.interface:
            raise ValueError("Select the commissioned protection interface")
        protected = policy.protected_prefixes + [
            "::/128",
            "::1/128",
            "fe80::/10",
            "ff00::/8",
        ]
        if address.ipv4_mapped is not None or any(
            address in IPv6Network(p) for p in protected
        ):
            raise ValueError(
                "This address is protected infrastructure or is not an eligible IPv6 source"
            )
        for entry in await self.repo.list("allowlist", limit=None):
            if entry.get("mode") != self.settings.mode:
                continue
            if entry.get("expires_at") and parse_time(entry["expires_at"]) <= utcnow():
                continue
            if address in IPv6Network(entry["network"]):
                raise ValueError("This address is allowlisted")
        actions = await self.repo.list("actions", limit=None)
        ongoing = [
            a
            for a in actions
            if a["id"] != ignore_action_id
            and a["mode"] == self.settings.mode
            and a["state"]
            in ("awaiting_approval", "active", "applying", "uncertain", "revoking")
        ]
        if any(a["target"] == target for a in ongoing):
            raise ValueError("This source already has an active or unresolved action")
        if len(ongoing) >= policy.max_active:
            raise ValueError("Maximum active protection actions reached")
        if automatic and any(
            a["mode"] == self.settings.mode
            and a["target"] == target
            and (utcnow() - parse_time(a["created_at"])).total_seconds()
            < policy.cooldown_seconds
            for a in actions
        ):
            raise ValueError("Source is within its action cooldown")
        if self.settings.mode == "live" and not self.settings.pfsense_commissioned:
            raise ValueError(
                "Commission the dedicated firewall rule before enabling protection"
            )
        if (
            automatic
            and self.settings.mode == "live"
            and not self.settings.independent_expiry_verified
        ):
            raise ValueError(
                "Independent expiry must be verified before live Auto mode"
            )

    async def propose(self, request, actor, origin="Manual", automatic=False):
        async with self.lock:
            identifier = request.idempotency_key
            existing = await self.repo.get("actions", identifier)
            if existing:
                if (
                    existing["mode"] != self.settings.mode
                    or existing["target"] != request.target
                    or existing["interface"] != request.interface
                ):
                    raise ValueError(
                        "Idempotency key belongs to a different action or operating mode"
                    )
                return existing
            await self.validate(request.target, request.interface, automatic=automatic)
            now = utcnow()
            action = dict(
                id=identifier,
                target=request.target,
                interface=request.interface,
                reason=request.reason,
                state="awaiting_approval",
                created_at=now.isoformat(),
                expires_at=None,
                ttl_minutes=request.ttl_minutes,
                verified_at=None,
                anomaly_id=request.anomaly_id,
                actor=actor,
                origin=origin,
                mode=self.settings.mode,
                error=None,
            )
            await self.repo.put("actions", action)
            await self.repo.audit(
                actor,
                "Action proposed",
                f"{request.target}: {request.reason}",
                self.settings.mode,
            )
            if automatic:
                return await self._apply(action, actor)
            return action

    async def _apply(self, action, actor):
        if action["mode"] != self.settings.mode:
            raise ValueError("Action belongs to another operating mode")
        await self.validate(
            action["target"], action["interface"], ignore_action_id=action["id"]
        )
        action.update(
            state="applying",
            actor=actor,
            expires_at=(
                utcnow() + timedelta(minutes=action["ttl_minutes"])
            ).isoformat(),
        )
        await self.repo.put("actions", action)
        try:
            if not await self.firewall.set_block(action["target"], True):
                raise FirewallError("Firewall did not verify the block")
            action.update(state="active", verified_at=utcnow().isoformat(), error=None)
        except Exception as exc:
            action.update(state="uncertain", error=str(exc))
        await self.repo.put("actions", action)
        await self.repo.audit(
            actor, "Block " + action["state"], action["target"], self.settings.mode
        )
        return action

    async def approve(self, identifier, actor):
        async with self.lock:
            action = await self.repo.get("actions", identifier)
            if not action:
                raise ValueError("Action not found")
            if action["state"] != "awaiting_approval":
                raise ValueError("Only pending actions can be approved")
            return await self._apply(action, actor)

    async def revoke(self, identifier, actor, reason="Administrator revoked"):
        async with self.lock:
            action = await self.repo.get("actions", identifier)
            if not action or action["mode"] != self.settings.mode:
                raise ValueError("Action not found in this operating mode")
            if action["state"] == "revoked":
                return action
            if action["state"] not in ("active", "uncertain", "applying", "revoking"):
                raise ValueError("This action has not been applied")
            action.update(state="revoking")
            await self.repo.put("actions", action)
            try:
                if not await self.firewall.set_block(action["target"], False):
                    raise FirewallError("Removal not verified")
                action.update(
                    state="revoked",
                    verified_at=utcnow().isoformat(),
                    error=None,
                    revoke_reason=reason,
                )
            except Exception as exc:
                action.update(
                    state="uncertain",
                    error="Revocation failed: " + str(exc),
                    revoke_requested=True,
                )
            await self.repo.put("actions", action)
            await self.repo.audit(
                actor,
                "Revocation " + action["state"],
                action["target"],
                self.settings.mode,
            )
            return action

    async def expire(self):
        for action in await self.repo.list("actions", limit=None):
            if action["mode"] != self.settings.mode or action["state"] not in (
                "active",
                "uncertain",
                "applying",
                "revoking",
            ):
                continue
            if action.get("revoke_requested") or (
                action.get("expires_at")
                and parse_time(action["expires_at"]) <= utcnow()
            ):
                await self.revoke(action["id"], "expiry-worker", "TTL elapsed")

    async def consider(self, anomaly):
        from src.common.contracts import ActionRequest

        policy = await self.policy()
        target = anomaly.get("src_ip")
        if not target:
            return None
        key = (target, anomaly.get("interface", "WAN"))
        timestamp = parse_time(anomaly["timestamp"])
        fresh = 0 <= (utcnow() - timestamp).total_seconds() <= 15
        eligible = (
            anomaly.get("complete")
            and anomaly.get("source_attributed")
            and fresh
            and anomaly.get("score", 0) >= policy.threshold
            and anomaly.get("mode") == self.settings.mode
        )
        previous, count = self.streaks.get(key, (None, 0))
        if previous and timestamp <= previous:
            return None
        contiguous = (
            previous
            and int(timestamp.timestamp() // 5) == int(previous.timestamp() // 5) + 1
            and 0 < (timestamp - previous).total_seconds() <= 7
        )
        self.streaks[key] = (
            timestamp,
            (count + 1 if contiguous else 1) if eligible else 0,
        )
        if (
            not eligible
            or policy.paused
            or policy.mode == "notify"
            or self.streaks[key][1] < policy.consecutive_windows
        ):
            return None
        request = ActionRequest(
            target=target,
            interface=key[1],
            reason="Sustained source-attributed IPv6 anomaly",
            ttl_minutes=policy.ttl_minutes,
            anomaly_id=anomaly["id"],
            idempotency_key="auto-" + anomaly["id"],
        )
        try:
            return await self.propose(
                request, "policy-worker", "ML policy", automatic=policy.mode == "auto"
            )
        except ValueError:
            return None
