import asyncio
import uuid
from datetime import timedelta
from src.common.contracts import utcnow


SOURCES = [
    "2001:db8:85a3::8a2e:370:7334",
    "2001:db8:3c4d:15::27",
    "2001:db8:abcd:12::8",
    "2001:db8:1234::42",
    "2001:db8:8f12::9",
    "2001:db8:1122::17",
]
KINDS = [
    "ICMPv6 flood detected",
    "TCP SYN flood over IPv6",
    "IPv6 UDP amplification",
    "Neighbor discovery exhaustion",
    "IPv6 fragment flood",
    "Abnormal connection rate",
]


def traffic_point(index, timestamp):
    from src.ml.service import demo_features

    features = demo_features(attack=index % 18 < 6, seed=index)
    return {
        "id": str(uuid.uuid4()),
        "timestamp": timestamp.isoformat(),
        "pps": features["packet_count"] / 5,
        "bps": features["byte_count"] * 8 / 5,
        "score": None,
        "blocked": None,
        "mode": "demo",
    }


async def seed(repo, models, firewall):
    if await repo.config("demo_seeded"):
        for action in await repo.list("actions"):
            if action.get("mode") == "demo" and action["state"] == "active":
                firewall.addresses.add(action["target"])
        return
    from src.ml.service import demo_features

    scores = await asyncio.to_thread(
        models.score_batch,
        [demo_features(attack=i % 18 < 6, seed=i) for i in range(60)],
    )
    # First inference can load/compile optional explainers; timestamp the demo
    # after that work so its initial five-minute chart is fresh on cold starts.
    now = utcnow()
    for i in range(60):
        point = traffic_point(i, now - timedelta(seconds=(59 - i) * 5))
        point["score"] = scores[i]["score"]
        await repo.put("traffic", point)
    for i in range(14):
        await repo.put(
            "alerts",
            {
                "id": f"demo-alert-{i}",
                "timestamp": (now - timedelta(seconds=i * 43)).isoformat(),
                "src_ip": SOURCES[i % 6],
                "dest_ip": "2001:db8:1::10",
                "interface": "WAN",
                "severity": ["critical", "high", "high", "medium", "medium", "low"][
                    i % 6
                ],
                "signature": KINDS[i % 6],
                "sid": str(2103000 + i % 6),
                "protocol": ["ICMPv6", "TCP", "UDP", "ICMPv6", "IPv6", "TCP"][i % 6],
                "packets": int(94200 / (i + 1)),
                "disposition": "new",
                "origin": "Suricata",
                "mode": "demo",
            },
        )
    await repo.put(
        "interfaces",
        {
            "id": "wan",
            "name": "WAN",
            "address": "2001:db8:1::1/64",
            "status": "running",
            "description": "External IPv6 interface",
            "blocking": "IPS · inline",
            "pattern": "Hyperscan",
            "mode": "demo",
        },
    )
    await repo.put(
        "interfaces",
        {
            "id": "lan",
            "name": "LAN",
            "address": "2001:db8:2::1/64",
            "status": "running",
            "description": "Internal network",
            "blocking": "Detection only",
            "pattern": "Hyperscan",
            "mode": "demo",
        },
    )
    await repo.put(
        "allowlist",
        {
            "id": "demo-gateway",
            "network": "2001:db8:1::1/128",
            "reason": "Management gateway",
            "created_at": now.isoformat(),
            "expires_at": None,
            "mode": "demo",
        },
    )
    await repo.audit(
        "system",
        "Demo initialized",
        "Synthetic IPv6 traffic. Firewall operations are simulated.",
        "demo",
    )
    await repo.set_config("demo_seeded", {"value": True})
