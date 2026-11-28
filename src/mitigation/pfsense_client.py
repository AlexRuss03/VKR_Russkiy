import asyncio
import ipaddress
import httpx
from urllib.parse import urlparse


class FirewallError(RuntimeError):
    pass


class DemoFirewall:
    def __init__(self):
        self.addresses: set[str] = set()

    async def health(self):
        return {
            "connected": True,
            "detail": "Simulated firewall · no network changes",
            "provider": "Demo adapter",
        }

    async def set_block(self, target: str, enabled: bool):
        (self.addresses.add if enabled else self.addresses.discard)(target)
        return (target in self.addresses) == enabled


class PfSenseClient:
    """Mutates only a commissioned alias; never creates/reorders arbitrary rules."""

    def __init__(self, settings, transport=None):
        self.settings = settings
        self.lock = asyncio.Lock()
        self.client = httpx.AsyncClient(
            base_url=settings.pfsense_url or "https://not-configured.invalid",
            headers={"X-API-Key": settings.pfsense_api_key},
            verify=settings.pfsense_verify_tls,
            timeout=15,
            transport=transport,
        )

    async def request(self, method, path, **kwargs):
        # Mutations are not blindly retried; the caller reconciles by re-reading.
        try:
            response = await self.client.request(method, "/api/v2" + path, **kwargs)
            response.raise_for_status()
            body = response.json()
            if body.get("status") not in ("ok", "success", None):
                raise FirewallError("pfSense rejected the request")
            return body.get("data", body)
        except (httpx.HTTPError, ValueError) as exc:
            raise FirewallError(
                f"Firewall request failed ({type(exc).__name__}); state requires reconciliation"
            ) from exc

    async def alias(self):
        rows = await self.request(
            "GET", "/firewall/aliases", params={"name": self.settings.pfsense_alias}
        )
        matches = [
            row for row in rows if row.get("name") == self.settings.pfsense_alias
        ]
        if len(matches) != 1 or matches[0].get("type") != "host":
            raise FirewallError("Commission the dedicated IPv6 Guard host alias first")
        if "IPv6 Guard" not in matches[0].get("descr", ""):
            raise FirewallError("Alias ownership marker is missing")
        return matches[0]

    async def health(self):
        if not self.settings.pfsense_url or not self.settings.pfsense_api_key:
            return {
                "connected": False,
                "detail": "Configure the pfSense URL and API key",
                "provider": "pfrest v2",
            }
        try:
            await self.alias()
            return {
                "connected": True,
                "detail": "Dedicated alias is reachable",
                "provider": "pfrest v2",
            }
        except FirewallError as exc:
            return {"connected": False, "detail": str(exc), "provider": "pfrest v2"}

    async def set_block(self, target: str, enabled: bool):
        target = str(ipaddress.IPv6Address(target))
        if self.settings.mode != "live":
            raise FirewallError("The real firewall adapter requires live mode")
        if (
            not self.settings.pfsense_verify_tls
            or urlparse(self.settings.pfsense_url).scheme != "https"
            or not self.settings.pfsense_api_key
        ):
            raise FirewallError(
                "A trusted HTTPS endpoint and API key are required for firewall writes"
            )
        if not self.settings.pfsense_commissioned:
            raise FirewallError("Firewall rule commissioning has not been confirmed")
        async with self.lock:
            alias = await self.alias()
            addresses = list(alias.get("address", []))
            desired = (
                sorted(set(addresses + [target]))
                if enabled
                else [a for a in addresses if a != target]
            )
            if set(addresses) != set(desired):
                await self.request(
                    "PATCH",
                    "/firewall/alias",
                    json={
                        "id": alias["id"],
                        "address": desired,
                        "detail": [],
                        "apply": True,
                    },
                )
            # Verify running table, not merely the persisted alias configuration.
            for delay in (0, 0.25, 0.75, 1.5):
                if delay:
                    await asyncio.sleep(delay)
                status = await self.request("GET", "/firewall/apply")
                if not status.get("applied"):
                    continue
                table = await self.request(
                    "GET",
                    "/diagnostics/table",
                    params={"id": self.settings.pfsense_alias},
                )
                if (
                    not isinstance(table, dict)
                    or not isinstance(table.get("entries"), list)
                    or table.get("name", table.get("id")) != self.settings.pfsense_alias
                ):
                    raise FirewallError(
                        "Malformed running-table response; removal cannot be verified"
                    )
                entries = table["entries"]
                values = []
                for item in entries:
                    value = (
                        item
                        if isinstance(item, str)
                        else item.get("address", item.get("ip", ""))
                    )
                    try:
                        network = ipaddress.IPv6Network(value, strict=False)
                        if network.prefixlen != 128:
                            raise ValueError("Non-host entry in application alias")
                        values.append(str(network.network_address))
                    except ValueError:
                        raise FirewallError(
                            "Invalid running-table address; effective state cannot be verified"
                        )
                if (target in values) == enabled:
                    return True
            raise FirewallError(
                "Configuration submitted; effective firewall state is not verified"
            )

    async def close(self):
        await self.client.aclose()
