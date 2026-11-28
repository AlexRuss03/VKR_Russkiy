"""Persistent in-app notifications; no external delivery providers."""

from uuid import NAMESPACE_URL, uuid5


async def notify(repo, anomaly):
    """Create one mode-scoped inbox entry per anomaly when notifications are enabled."""
    mode = anomaly["mode"]
    preferences = await repo.config("settings:" + mode, {})
    if not preferences.get("notifications_enabled", False):
        return None
    identifier = str(uuid5(NAMESPACE_URL, f"in_app:{mode}:{anomaly['id']}"))
    existing = await repo.get("notifications", identifier)
    if existing:
        return existing
    return await repo.put(
        "notifications",
        {
            "id": identifier,
            "channel": "in_app",
            "mode": mode,
            "timestamp": anomaly["timestamp"],
            "anomaly_id": anomaly["id"],
            "title": anomaly["kind"],
            "message": (
                f"Source: {anomaly.get('src_ip') or 'unattributed'}; "
                f"interface: {anomaly['interface']}; score: {anomaly['score']:.3f}. "
                "Review the anomaly evidence before taking action."
            ),
            "read_at": None,
        },
    )
