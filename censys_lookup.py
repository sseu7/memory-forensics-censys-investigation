"""Save Censys Platform observations for one IP address."""

import argparse
import os
from ipaddress import ip_address
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", nargs="?", default="8.8.8.8", type=ip_address)
    parser.add_argument("--output", type=Path, default=Path("censys_results.json"))
    args = parser.parse_args()
    address = args.ip
    if not address.is_global or address.is_multicast or getattr(address, "scope_id", None):
        parser.error("enter a publicly routable unicast IP address")
    if args.output.exists():
        parser.error(f"{args.output} already exists. Choose a new --output path.")
    token = os.getenv("CENSYS_API_TOKEN")
    if not token:
        parser.error("set CENSYS_API_TOKEN in this terminal before running a lookup")

    try:
        from censys_platform import SDK
        from censys_platform.models import SDKBaseError
        from httpx import HTTPError
    except ImportError:
        parser.exit(1, "Install dependencies with python -m pip install -r requirements.txt\n")

    try:
        with SDK(personal_access_token=token) as sdk:
            result = sdk.global_data.get_host(host_id=str(address), timeout_ms=30000)
            payload = result.model_dump_json(indent=2)
        with args.output.open("x", encoding="utf-8") as output:
            output.write(payload + "\n")
    except SDKBaseError as error:
        parser.exit(1, f"Censys returned HTTP {error.status_code} for {address}.\n")
    except HTTPError as error:
        parser.exit(1, f"Censys request failed for {address} ({type(error).__name__}).\n")
    except OSError as error:
        parser.exit(1, f"Could not save the response: {error}\n")
    print(f"Saved Censys observations for {address} to {args.output}")


if __name__ == "__main__":
    main()
