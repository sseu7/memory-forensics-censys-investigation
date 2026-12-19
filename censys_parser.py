"""Read a saved Censys Platform response without making an API request."""

import argparse
import json
from ipaddress import ip_address
from pathlib import Path


def read_host(path):
    response = json.loads(path.read_text(encoding="utf-8-sig"))
    try:
        # The SDK wraps the API response in one extra "result" object.
        result = response["result"]
        host = result.get("result", result)["resource"]
        address = str(ip_address(host["ip"]))
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise ValueError(f"{path} does not contain a Censys host response") from error

    location = host.get("location") or {}
    network = host.get("autonomous_system") or {}
    return {
        "ip": address,
        "asn": network.get("asn"),
        "network": network.get("name"),
        "country": location.get("country"),
        "city": location.get("city"),
        "services": [
            {
                "port": service.get("port"),
                "protocol": service.get("protocol"),
                "transport_protocol": service.get("transport_protocol"),
                "scan_time": service.get("scan_time"),
            }
            for service in host.get("services") or []
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", type=Path,
                        default=Path("censys_results.json"))
    args = parser.parse_args()
    try:
        print(json.dumps(read_host(args.input), indent=2))
    except (AttributeError, OSError, TypeError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
