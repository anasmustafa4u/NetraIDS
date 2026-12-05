# NetraIDS Phase 14 dataset inventory

The first expansion candidate is the processed CSE-CIC-IDS2018 flow CSV collection. CIC-IDS2017 anchors the development baseline. CIC-UNSW-NB15 provides a candidate from a different recording program, and CIC-DDoS2019 can supplement underrepresented classes. Reserve TRUST Lab for the full-feature external evaluation and HIKARI-2021 and CTU-13 for a separately trained common-feature evaluation. The structured inventory records versions, roles, acquisition paths, terms, schemas, and reasons for each selection. Publisher metadata was reviewed on November 25, 2026. [Versioned inventory](../benchmarks/dataset-inventory-v1.json)

## Training size baseline

| Population | Rows | What the count measures |
| --- | ---: | --- |
| Deployed RC1 Random Forest v3 | 163,315 | Fitted row count read from the local trusted model. Its SHA-256 matched the artifact in the RC1 release manifest. |
| Phase 5 reference benchmark | 93,323 | Training rows from six capture files, with 32,000 test flows held out separately. |
| Original Random Forest | 2,264,432 | Fitted rows from the earlier random-row experiment. |
| Legacy cleaned CIC-IDS2017 CSV | 2,830,540 | Total records in the cleaned local input, including the old train and test populations. |
| Eight local raw CIC-IDS2017 CSVs | 3,119,345 | CSV records before local cleaning. This total describes the installed full-flow files. |

The roadmap target uses the deployed artifact as the denominator. **Five to six times 163,315 is 816,575–979,890 eligible training flows.** Phase 16 will count only valid, deduplicated flows assigned to training and report the achieved multiplier. The historical full-volume forest remains a separate comparison point. Its five-to-sixfold range would be 11,322,160–13,586,592 fitted rows. The deployed artifact gives an exact fit count but lacks a complete capture-level training receipt, so a controlled size experiment still needs a new, reproducible comparison split. [RC1 model inventory](../release/manifest.json) · [Original forest report](../reports/random_forest_report.txt) · [Phase 5 reference](../benchmarks/cicids2017-v1.reference.json)

## Development sources

| Source and variant | Candidate population | Decision and admission checks |
| --- | ---: | --- |
| **CIC-IDS2017 GeneratedLabelledFlows** | 3,119,345 local pre-cleaning records | Use as the anchor. Preserve recording days and files. Treat MachineLearningCSV, the bundled sample, and corrected re-extractions as variants of the same capture lineage. Measure exclusions for ambiguous labels or unusable fields. [Publisher](https://www.unb.ca/cic/datasets/ids-2017.html) · [Original paper](https://doi.org/10.5220/0006639801080116) · [Capture and label error analysis](https://intrusion-detection.distrinet-research.be/CNS2022/) |
| **CSE-CIC-IDS2018 AWS processed CSVs** | 16,233,002 published records before cleaning, ten listed objects totaling 6,886,649,507 bytes | Audit first. Keep recording days intact. Check repeated headers, feature and label spelling, nonfinite rates, duplicate vectors, and availability of endpoint and time evidence. Publisher byte sizes describe the current objects. Row counts are a published estimate pending local validation. [Publisher](https://www.unb.ca/cic/datasets/ids-2018.html) · [AWS catalog](https://registry.opendata.aws/cse-cic-ids2018/) · [Published count](https://doi.org/10.3390/s23042171) |
| **CIC-UNSW-NB15 Augmented 2024 sample** | 447,915 sampled flow rows from the publisher’s table | Consider for source diversity after validating the pairing between `Data.csv` and `Label.csv`, recording provenance, and how unmatched flows were labeled. The full export and original or NetFlow versions share the same capture lineage. [CIC derivative](https://www.unb.ca/cic/datasets/cic-unsw-nb15.html) · [UNSW parent](https://research.unsw.edu.au/projects/unsw-nb15-dataset) |
| **CIC-DDoS2019 original processed CSVs** | 50,063,112 January and 20,364,525 March records in a published reanalysis | Optional supplement. Keep the two original days separate, verify label spellings against the actual files, and account for the existing UDPLag derivative. The two days have very few benign records relative to total size. Use development data with sufficient verified benign coverage for threshold calibration. [Publisher](https://www.unb.ca/cic/datasets/ddos-2019.html) · [Original paper](https://doi.org/10.1109/CCST.2019.8888419) · [Published reanalysis](https://doi.org/10.1049/2024/1056705) |

The three CIC collections share extraction conventions and aspects of lab methodology. Count their distinct recordings by verified provenance. Assess generalization on separate testbeds. Select one representation of each recording for a given experiment and check for capture or exact-row overlap before splitting. A repeated feature vector on its own does not establish a shared recording.

## Reserved external evaluation

| Source and version | Published scope | Evaluation boundary |
| --- | --- | --- |
| **TRUST Lab, version 0** | Approximately 4.6 million bidirectional flows in 16 single-class CSVs | Primary full-feature candidate. Keep the entire testbed out of fitting, threshold tuning, and candidate selection. Confirm the CICFlowMeter v4 feature semantics and the original session boundaries before making capture-level claims. Single-class sessions support flow-level testing with limited evidence about mixed-traffic incident behavior. [UPCT dataset and CC BY 4.0 notice](https://portalinvestigacion.upct.es/documentos/69821f20df011a1efbe63b28?lang=en_US) · [Publisher study](https://doi.org/10.3389/fcomp.2026.1803271) |
| **HIKARI-2021, version 1.3.5** | 555,278 published flows. The CSV ZIP is listed at 68.4 MB. | Alternate external test for a common-feature model. Validate Zeek feature semantics and session metadata. Report observed background separately from explicitly generated benign traffic. [Versioned deposit](https://zenodo.org/records/5199540) · [Original paper](https://doi.org/10.3390/app11177868) |
| **CTU-13 bidirectional Argus flows** | 13 scenarios | Group by original scenario and campaign. Exclude Background from confirmed binary metrics. Scope the test to common protocol, timing, packet, and byte fields that can be matched. [Dataset](https://www.stratosphereips.org/datasets-ctu13) · [Lab terms](https://www.stratosphereips.org/datasets-overview) |
| **ASEADOS-SDN-IoT pinned RC1 CSV** | 457,044 verified labeled flows | Use only for regression. RC1 and Phase 13 already measured this population. The merged CSV lacks original capture IDs for grouped evaluation. [Publisher notes and reuse terms](https://aseados.ucd-cs.ie/datasets/SDN-IoT/README.txt) · [Frozen dataset manifest](../benchmarks/independent-release-v1.json) |

The confirmatory corpus remains sealed for model development. Inspections needed to qualify a source should be limited to its published schema, capture metadata, and source fingerprints. Final scoring and any alternate representation must follow the Phase 18 protocol. Keep identifiers, file names, recording groups, and label-derived fields in provenance rather than model inputs.

The separate Phase 30 review records exact verified file identities where available, the current decisions, and what evidence each pending testbed needs before admission. [Independent admission report](phase30-admission.md)

## Deferred representations

- **NF-UQ-NIDS-v2** publishes 75,987,976 flows with 43 NetFlow features. The merged file contains the same recording families as its four source datasets. Use it only for a separately specified NetFlow study with family-aware partitions. [Publisher catalog](https://staff.itee.uq.edu.au/marius/NIDS_datasets/) · [Versioned record](https://researchdata.edu.au/nf-uq-nids-v2/3370545)
- **CIC-ToN-IoT** looks compatible at the exporter level. Two records report different population sizes for the same deposit. Qualify the exact file and verify grouping and terms before choosing it. [Repository record](https://researchdata.edu.au/cic-ton-iot/3370539) · [Publisher catalog](https://staff.itee.uq.edu.au/marius/NIDS_datasets/)
- **CICIoT2023** provides packet-window rows with class-dependent aggregation in the published pipeline. Its row count cannot be added to a bidirectional-flow training target. [Publisher dataset](https://www.unb.ca/cic/datasets/iotdataset-2023.html) · [Original methodology](https://doi.org/10.3390/s23135941)

## Verify the inventory and acquire files

Run the inventory check from the repository root with Python 3.13. The check needs only Git-tracked metadata. Supplying the local baseline model verifies its SHA-256 without loading it.

```bash
python3.13 -m src.dataset_inventory
python3.13 -m src.dataset_inventory --source cse-cic-ids2018-aws-flow-csv
python3.13 -m src.dataset_inventory --baseline-model models/random_forest_v3.joblib
```

For the first Phase 15 compatibility pass, the AWS registry provides anonymous access to the exact processed CSVs listed in the inventory. The smallest listed object is `Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv` at 107,842,858 bytes. Use the exact key, including publisher capitalization and spelling. The full processed set is about 6.89 GB before local copies and downstream outputs. [AWS access details](https://registry.opendata.aws/cse-cic-ids2018/)

```bash
netra_source_dir="data/raw/cse-cic-ids2018"
mkdir -p "$netra_source_dir"
aws s3 cp --no-sign-request --region ca-central-1 \
  's3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv' \
  "$netra_source_dir/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv"
shasum -a 256 "$netra_source_dir/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv"
```

For the other sources, use the publisher release and archive named in the inventory. CIC’s request forms could be located during this phase. Delivery of those archives and the external candidate CSVs remains unverified. For every acquired file, record the source URL or object key, acquisition date, version, archive member, exact byte count, and SHA-256. Compare to the listed metadata before adding it to the corpus build. [Acquisition records](../benchmarks/dataset-inventory-v1.json)

## Paper artifact contents and reuse

The paper artifact can include publisher citations, acquisition instructions, verified digests, split manifests, aggregate scores, and original NetraIDS fixtures. CIC permits attributed redistribution for its collections and requires an AWS registry citation for CSE-CIC-IDS2018. TRUST Lab and ASEADOS-SDN-IoT specify CC BY 4.0. Keep derivative or version-specific archives with unresolved terms local, including CIC-UNSW-NB15, CIC-ToN-IoT, HIKARI-2021 v1.3.5, and UQ’s combined NetFlow deposit, until those terms are established. [CIC reuse FAQ](https://www.unb.ca/cic/datasets/) · [CSE-CIC-IDS2018 dataset terms](https://www.unb.ca/cic/datasets/ids-2018.html#License) · [TRUST Lab record](https://portalinvestigacion.upct.es/documentos/69821f20df011a1efbe63b28?lang=en_US) · [ASEADOS terms](https://aseados.ucd-cs.ie/datasets/SDN-IoT/README.txt)
