from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ROOT / ".env"), extra="ignore", env_prefix="GUARD_"
    )
    mode: str = "demo"
    database_url: str = "sqlite+aiosqlite:///./data/guard.db"
    redis_url: str = ""
    admin_username: str = "admin"
    admin_password: str = ""
    secure_cookies: bool = False
    pfsense_url: str = ""
    pfsense_api_key: str = ""
    pfsense_alias: str = "IPV6_GUARD_BLOCKS"
    pfsense_verify_tls: bool = True
    pfsense_commissioned: bool = False
    independent_expiry_verified: bool = False
    eve_path: str = ""
    ssh_host: str = ""
    ssh_user: str = ""
    ssh_key: str = ""
    ssh_known_hosts: str = ""
    packet_path: str = ""
    collector_interface: str = "WAN"
    collector_sensor: str = "pfsense"
    collector_spool_bytes: int = 1073741824
    telemetry_stale_seconds: int = 30


settings = Settings()
