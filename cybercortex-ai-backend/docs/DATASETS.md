# Public datasets

Both datasets were downloaded with the Kaggle CLI into `data/raw/` on 2026-10-29. File hashes are in `data/raw/MANIFEST.json` (`cybercortex verify-datasets` recomputes them). The raw files are not redistributed with this project.

## CIC-IDS2017

| Item | Value |
|---|---|
| Link given | https://www.kaggle.com/dsv/4059877 → resolves to `dhoogla/cicids2017` **version 3** |
| Version used | **version 1** (`kaggle datasets download -d dhoogla/cicids2017 -v 1`) |
| Why not version 3 | Version 3 contains only `*-no-metadata.parquet` files, which have no timestamps, IPs or ports, so they cannot support event correlation. Version 1 contains the original CICFlowMeter CSVs with `Flow ID`, source/destination IP and port, `Timestamp` and `Label`. |
| Licence | CC BY-NC-SA 4.0 (as listed on Kaggle): non-commercial use, attribution, share-alike |
| Citation | I. Sharafaldin, A. Habibi Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," Proc. ICISSP 2018. Canadian Institute for Cybersecurity, University of New Brunswick. |
| Files | 8 day files, 84 columns each |

| File | SHA-256 |
|---|---|
| Benign-Monday-WorkingHours.pcap_ISCX.csv | `c4bb50ea21e13d2db4a01a0b62346e1b1521e4f30273ff632fc64ecb10c08e02` |
| Bruteforce-Tuesday-WorkingHours.pcap_ISCX.csv | `df84d8ef67cf71cd967fe65e0ec8fbb6171a6abd4926febcb8ec9837bfbb84a1` |
| DoS-Wednesday-WorkingHours.pcap_ISCX.csv | `e98d5d7b4c1992836fefd4f73e4b7c4c2f17290a06d7d7efcabc7d4cf9b95b74` |
| WebAttacks-Thursday-WorkingHours-Morning.pcap_ISCX.csv | `3e0b92e5806a0c21a3d45469b0293d338d0f67b86869209d04a5ca30d0e950a7` |
| Infiltration-Thursday-WorkingHours-Afternoon.pcap_ISCX.csv | `c6d6db78862e59ee194d435a4d72c3b5cba86040fe47e7a57a6f19d600937d11` |
| Botnet-Friday-WorkingHours-Morning.pcap_ISCX.csv | `c9f5db6b9af2f3b4a4367faf4a3e3ca12c09fc2a856c0101a5aac19c5677ea1e` |
| Portscan-Friday-WorkingHours-Afternoon.pcap_ISCX.csv | `99b455f41cf011cafb1b694ba1f77f0576ad565643898e0e61ab6f3fd72bbbd3` |
| DDoS-Friday-WorkingHours-Afternoon.pcap_ISCX.csv | `f5ff6ee13f455c8c58d840676479f324b80a0da8ae73e16a04b9ed0157352dec` |

### Adapter decisions (from inspecting the files)

`app/ingest/public.py::CICIDS2017Adapter`:

- **Timestamps** are day-first (`7/7/2017 1:00`), have minute resolution and are in the capture lab's local time (ADT, UTC−3). They use a 12-hour clock **without AM/PM**. The capture ran about 08:55–17:10, so hours 1–7 are read as 13:00–19:00. This is an assumption: it is flagged on every affected event as `timestamp_pm_assumed`, and the evaluation reports how many flows it affected.
- **Duplicate header**: CICFlowMeter writes `Fwd Header Length` twice. The second copy is renamed `Fwd Header Length.1` rather than overwriting the first.
- **Labels**: some web-attack labels contain a mis-encoded dash (`Web Attack � Brute Force`) and are normalised to `Web Attack - Brute Force`. The `Label` column goes to `gt_event_labels` only.
- **Non-finite values** (`Infinity`, `NaN` in rate columns) are stored as missing and listed in `non_finite_fields`.
- **Exact duplicate rows** (identical apart from the label) are dropped and counted.
- Flows carry no user, host name, process, application or database fields; those stay `null`.

## MSCAD — Multi-Step Cyber-Attack Dataset

| Item | Value |
|---|---|
| Link given | https://www.kaggle.com/dsv/3830715 → `drjamailalsawwa/mscad` version 4 |
| Version used | 4; `MSCAD.csv` only (the PCAP captures were not downloaded) |
| Licence | **Unknown**: Kaggle lists it as "unknown". Confirm terms with the authors before redistributing. |
| Citation | Use the authors' preferred citation from the dataset page (Kaggle owner `drjamailalsawwa`, version 4). |
| `MSCAD.csv` SHA-256 | `cb42b88d85f0a1b136198829ab15eb39ee319338fcee4f668caa774113bcd6cc` |
| `MSCAD.csv.zip` SHA-256 | `1d90e5c115f29232f8b2c5c1a5d2de2ff6cce3e7274ac887ec89f74e7f0bb2f7` |
| Rows / features | 128,799 rows; 66 flow-statistic features + `Label` |
| Classes | Brute_Force 88,502 · Normal 28,502 · Port_Scan 11,081 · HTTP_DDoS 641 · ICMP_Flood 45 · Web_Crwling 28 (spelling as in the file) |

### Decision

`MSCAD.csv` has **no timestamp, IP address or port**, so it cannot be turned into events, correlated, graphed or used for attack paths. It is registered as a classification-only dataset (`cybercortex register-mscad`), and no events are created from it. Nothing is invented to make it fit the event model. Inspection found 36,768 exact duplicate feature rows, 4 of them with conflicting labels, which is why the classification protocol groups identical rows into the same fold.

Processing the MSCAD PCAPs with a flow extractor would allow correlation experiments. That has not been done here.

## Never joined

The synthetic data, CIC-IDS2017 and MSCAD describe different networks and periods. They are stored as separate datasets, evaluated separately, and no identifiers are matched across them.
