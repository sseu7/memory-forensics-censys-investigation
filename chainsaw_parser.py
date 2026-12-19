"""Extract Sysmon network destinations from a Chainsaw hunt JSON export."""

import argparse
import json
from ipaddress import ip_address
from pathlib import Path

from censys_parser import read_host


def network_events(path):
    detections = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(detections, list) or any(
        not isinstance(detection, dict) for detection in detections
    ):
        raise ValueError(f"{path} must contain a Chainsaw hunt --json array")

    for detection in detections:
        documents = detection.get("documents") or [detection.get("document") or {}]
        for document in documents:
            event = (document.get("data") or {}).get("Event") or {}
            system = event.get("System") or {}
            provider = system.get("Provider_attributes") or {}
            event_id = system.get("EventID")
            if isinstance(event_id, dict):
                event_id = event_id.get("#text")
            if (
                str(event_id) != "3"
                or provider.get("Name") != "Microsoft-Windows-Sysmon"
            ):
                continue
            fields = event.get("EventData") or {}
            destination = fields.get("DestinationIp")
            if not isinstance(destination, str):
                continue
            try:
                address = ip_address(destination)
            except ValueError:
                continue
            if address.version == 6 and address.ipv4_mapped:
                address = address.ipv4_mapped
            yield {
                "rule": detection.get("name"),
                "event_time": (system.get("TimeCreated_attributes") or {}).get("SystemTime"),
                "detection_time": detection.get("timestamp"),
                "computer": system.get("Computer"),
                "record_id": system.get("EventRecordID"),
                "log": document.get("path"),
                "image": fields.get("Image"),
                "destination_ip": str(address),
                "destination_port": fields.get("DestinationPort"),
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--censys", type=Path, action="append", default=[],
                        help="Match against a saved host response. Repeat for more responses.")
    args = parser.parse_args()
    try:
        hosts = {}
        for path in args.censys:
            host = read_host(path)
            hosts.setdefault(host["ip"], []).append({"file": str(path), **host})
        events = list(network_events(args.input))
        for event in events:
            event["censys_observations"] = hosts.get(event["destination_ip"], [])
        print(json.dumps({"network_detections": events}, indent=2))
    except (AttributeError, OSError, TypeError, ValueError) as error:
        parser.exit(1, f"Could not read investigation data: {error}\n")


if __name__ == "__main__":
    main()
