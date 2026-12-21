# Fixtures

Small, curated samples of real attack and normal activity, as JSON rows in the `LabWinEvent_CL` shape. Tests run every detection against these.

- `<technique>/attack.json`: events from the attack. The detection must find them.
- `<technique>/benign.json`: normal activity, mostly from the same machines. The detection must stay silent.
- `<technique>/manifest.yaml`: exactly how each file was built: which raw log files, which events count as attack, which as normal, which were left out of both, and why.

## Rebuilding them yourself
The fixtures are reproducible byte for byte from public data:

```
python3 scripts/fetch_datasets.py                 # downloads the raw logs, checks each against fixtures/sources.sha256
python3 -m lab fixtures build T1003.001           # rebuilds fixtures/T1003.001/*.json from them
```

The raw logs (about 64 MB for all eight techniques) go to `../datasets/splunk-attack-data`, or wherever `LAB_DATASETS` points, and are never committed.

## Source and licence
All events come from [Splunk Attack Data](https://github.com/splunk/attack_data) (Apache License 2.0), published by the Splunk Threat Research Team. Most were recorded with [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) in Splunk's Attack Range; the password spray data was recorded with [PurpleSharp](https://github.com/mvelazc0/PurpleSharp) and a generic spray tool. They have been converted from Windows XML to JSON and trimmed to what each test needs.
