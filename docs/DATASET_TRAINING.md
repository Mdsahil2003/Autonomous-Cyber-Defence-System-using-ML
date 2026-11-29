# Network dataset intake and shared features

Use labeled development CSVs from the sources below. Keep source tables, capture IDs, and intermediate probabilities in the ignored .training-data directory. Keep any sealed acceptance set separate. The intake command requires a development-purpose manifest and verifies each supplied export's SHA-256 before parsing it.

| Source | Published telemetry and label families | Access and terms |
| --- | --- | --- |
| NSL-KDD | Connection features, normal, DoS, Probe, R2L and U2R. Historical track only. | The checked-in TXT pair matches the two project-pinned hashes. Source describes historical benchmark use. [UNB NSL-KDD](https://www.unb.ca/cic/datasets/nsl.html) |
| CIC-IDS2017 | Labeled flow tables with DoS, DDoS, scans, authentication, web and other source labels | Publisher exposes research flow CSVs and asks users to cite the linked paper. [UNB CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) |
| CSE-CIC-IDS2018 | Day-separated flow tables with DoS, DDoS, brute force, web, bot and infiltration labels | Public AWS bucket. Cite the dataset and AWS listing. The publisher lists CICFlowMeter-V3. [UNB IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) · [AWS registry](https://registry.opendata.aws/cse-cic-ids2018/) |
| CIC-DDoS2019 | Labeled flow tables focused on DDoS, plus benign and source-specific labels | Publisher requests citation to dataset and paper. [UNB CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html) |
| UNSW-NB15 | Argus/Bro flow features with DoS, reconnaissance and source-specific attack labels | Publisher grants academic research use and provides citation conditions. Confirm rights for any other intended use. [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) |
| TON_IoT | Separate network, OS and IoT tables. Network labels include DoS, DDoS, scanning and source-specific classes | The publisher grants academic research use, requests citations, and directs commercial users to obtain permission. Document the network export terms in the manifest. [UNSW TON_IoT](https://research.unsw.edu.au/projects/toniot-datasets) |

The AWS public object listing was reachable and exposed processed ML files of about 108 MB to 4.05 GB per capture day. The listing supplies file identities and sizes. Local export hashes, sanitized files and capture-group manifests are still required to validate intake. Keep endpoint, email, identity and cloud conclusions on their respective telemetry tracks. Network class labels alone supply no verification for those operational detectors.

## Shared schema and leakage

- `duration_seconds` measures time between first and last observed packet of the same closed or expired flow. Intake accepts explicitly declared seconds or microseconds.
- `forward_packets` and `reverse_packets` count observed packets in the initiating and return directions of the same flow. They are integers. Establish the extractor's direction policy, timeout and closed-flow availability before pooling. These features are available at the end of a flow. A partial-flow model needs its own contract.
- Raw labels survive intake. Shared evaluation is restricted to explicit normal, DoS and Probe equivalents. Authentication attacks in flow tables and other source-specific labels retain their provenance. Unmapped labels become Unknown and stay visible in inventory counts.
- A development manifest records purpose, dataset slug, table path, SHA-256, source URL, version, terms reference, capture definition, equivalence evidence, group column, and an object mapping the three canonical features to exact source columns and declared units. The adapter restricts source columns and rejects missing, nonfinite or negative measurements and fractional packet counts. Equivalence evidence must cover how the source fields were measured. Store the manifest and CSV under .training-data.
- Split groups are capture days or related sessions from the source. Exact shared vectors spanning different groups or conflicting labels are excluded, and same-group repeats are deduplicated. Compare within-source, pooled training and a held source on aligned source check rows. The grouping audit reports hashed group IDs. A cross-group source classifier estimates capture fingerprints from the approved feature subset. All other metadata, including source IP, IDs, labels, timestamps and capture names, stays outside the predictor.

```powershell
& $python -B src/soc_multi_dataset.py --manifest '.training-data/cic17.json' --manifest '.training-data/unsw.json' --output '<new-audit.json>'
```

The grouped comparison remains pending compatible local exports. Each evaluated source requires identifiable groups and attack and benign support. Partial source labels or missing protocol evidence need to be resolved before declaring equivalence.