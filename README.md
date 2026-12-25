# Windows Event Log Investigation with Chainsaw and Censys

Trace an outbound Windows connection from the process that made it to a saved
Censys observation about its destination. This lab uses Sysmon and Chainsaw to
reconstruct the timeline. The Python scripts also support Censys lookups and
enrichment of Sysmon network detections from Chainsaw hunts.

## Investigation workflow

```mermaid
flowchart TD
    A[Windows Sysmon EVTX logs] --> B[Chainsaw hunt JSON]
    B --> C[Python event parser]
    D[Censys API] --> E[Saved host intelligence JSON]
    E --> F[Python correlation by destination IP]
    C --> F
    F --> G[Enriched network detections]
```

## Example correlation results

The following simplified table illustrates the output of an offline test using
synthetic Sysmon records and a synthetic Censys response. These are
documentation-only IP addresses; no live Censys lookup was performed for them.

| Sysmon event ID | Event record ID | Destination IP | Censys correlation |
| --- | --- | --- | --- |
| 3 (Network Connect) | 101 | `203.0.113.8` | Match found |
| 3 (Network Connect) | 102 | `203.0.113.9` | No match |

A matching Censys observation provides investigative context, not proof of
malicious activity. Unmatched detections remain available for further review.

## Verified lab case

Which process made the test connection to `8.8.8.8`, and which records tie the
connection to its launch?

| Time (UTC, December 18, 2026) | Sysmon event | Record ID | Observation |
| --- | --- | --- | --- |
| `00:07:40.480` | 1, Process Create | `99` | `codex.exe` launched `powershell.exe`. |
| `00:07:41.029` | 3, Network Connect | `107` | That PowerShell instance opened a TCP connection to `8.8.8.8:53`. |

Windows exported the two records as EVTX files. Chainsaw returned the same
record IDs, and their shared `ProcessGuid` linked the connection to the launch
549 ms earlier. The connection was a deliberate lab test. PowerShell matched the
event's `DestinationIp` to the saved Censys response, which listed ASN `15169`.
The Censys response describes the destination. The Sysmon records establish the
endpoint activity.

Use `chainsaw search` to extract known event IDs from an exported Sysmon log.
Set `$evtx` to the path of your export and run the searches below. The sample
path assumes an export containing both event types.

```powershell
$evtx = '.\case-data\sysmon.evtx'
chainsaw search -t 'Event.System.EventID: =1' --json -q $evtx
chainsaw search -t 'Event.System.EventID: =3' --json -q $evtx
```

In the JSON results, check `Event.System.EventRecordID` against the exported
records, then match `Event.EventData.ProcessGuid` across the two events.
The `chainsaw_parser.py` workflow below reads `chainsaw hunt` results. Keep
raw EVTX files, case outputs, and saved Censys responses in local storage.

## Read the existing Censys response

From the repository root, with Python 3.10 or newer:

```powershell
python censys_parser.py
```

The summary shows the IP, network and ASN, location, and observed services.
Pass a file path to read a different response. Reading a saved response works
offline and uses only the Python standard library.

## Export Chainsaw findings and correlate them

Use [Chainsaw v2](https://github.com/WithSecureOpenSource/chainsaw/releases),
its Sigma mapping, and [Sigma rules](https://github.com/SigmaHQ/sigma). On
Windows, put the Chainsaw executable on your PATH or substitute its full path.
Replace the example paths with the locations of your EVTX files, rules, and
mapping.

```powershell
New-Item -ItemType Directory -Force case-data
chainsaw hunt .\case-data\logs --sigma .\sigma\rules --mapping .\mappings\sigma-event-logs-all.yml --json --output .\case-data\chainsaw_results.json
python chainsaw_parser.py .\case-data\chainsaw_results.json --censys censys_results.json
```

The script reads the JSON array from `chainsaw hunt --json`. The report
includes matches for Sysmon Event ID 3 with a destination IP. Each row keeps
the rule name, event time, record ID, and source path. An empty report can
mean that no matching rule returned a Sysmon network connection. Omit
`--censys` to review the network detections on their own, or repeat it to
match additional saved host responses.

Treat a matching IP as context for triage. Compare the event time with the
Censys scan times before drawing conclusions about the activity.

## Look up one reviewed IP

Install the SDK and set `CENSYS_API_TOKEN` in your terminal before making a
live request. The example uses the same demonstration IP as the original
project. Keep raw responses and case-specific reports in `case-data/`.

```powershell
python -m pip install -r requirements.txt
New-Item -ItemType Directory -Force case-data
python censys_lookup.py 8.8.8.8 --output .\case-data\8.8.8.8.json
python censys_parser.py .\case-data\8.8.8.8.json
```

The lookup preserves any existing output file. A live request can use
account credits. [Censys Platform API documentation](https://docs.censys.com/reference/v3-globaldata-asset-host)
