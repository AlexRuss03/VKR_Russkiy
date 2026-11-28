"""Read-only integration checks. Does not change firewall state."""
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from src.common.config import Settings  # noqa: E402
from src.mitigation.pfsense_client import PfSenseClient  # noqa: E402

async def main():
    settings=Settings()
    result={'mode':settings.mode,'admin_password_configured':len(settings.admin_password)>=12,
        'commissioned':settings.pfsense_commissioned,'independent_expiry_verified':settings.independent_expiry_verified,
        'sftp_host_configured':bool(settings.ssh_host),'sftp_key_present':bool(settings.ssh_key and Path(settings.ssh_key).is_file()),
        'known_hosts_present':bool(settings.ssh_known_hosts and Path(settings.ssh_known_hosts).is_file()),
        'packet_metadata_configured':bool(settings.packet_path)}
    client=PfSenseClient(settings)
    try:result['firewall']=await client.health()
    finally:await client.close()
    print(json.dumps(result,indent=2))

if __name__=='__main__':asyncio.run(main())
