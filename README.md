# M2M Classification — Spotting Unusual MQTT and OPC UA Messages

I used a random forest to recognise unusual patterns in sensor messages. In a combined test of MQTT and OPC UA, it classified 996 of 1,000 synthetic messages correctly.

[See the five test results](results/metrics/summary.csv) · [Read the preprint](https://www.researchgate.net/publication/413543380_Machine_Learning-Based_Detection_of_Attacks_in_Industrial_Communication_Streams_MQTT_and_OPC_UA)

## Research Objective

The project investigates whether temporal and process-value features can distinguish formally valid communication produced by an authenticated participant from normal behavior. It preserves five classes: normal (internally labelled `benign`), burst, delay, spoof, and drift.

## Threat Model

The attacker is assumed to possess valid credentials and to submit syntactically and cryptographically valid messages. Transport encryption and authentication therefore remain intact; detection is performed on decrypted application-layer observations.

## Attack Classes

- **Burst:** manipulated message frequency through shortened inter-arrival times.
- **Delay:** intentionally delayed communication.
- **Spoofing:** manipulated temperature or humidity process values.
- **Drift:** gradual manipulation of process values.

## MQTT and OPC UA

The same protocol-independent synthetic source streams are transmitted through MQTT 3.1.1 and OPC UA clients. The captured logs expose a common schema used by the classifier. Locally generated certificates are deliberately excluded from publication.

## Dataset

`logs_stream/` contains 50 captured streams: five runs for each of five run types and each protocol. Every attack run contains 1,000 messages, including one contiguous 200-message attack phase; benign runs contain 1,000 normal messages. The publication evaluation samples balanced message sets only after assigning complete runs to train, validation, and test partitions.

Synthetic data can yield cleaner class separation than operational industrial traffic. The reported results apply only to the evaluated synthetic conditions and should not be interpreted as deployment performance.

The original script that produced the protocol-independent CSV files in `data/` is not present in the repository. Existing source CSVs and captured logs are therefore the reproducible inputs. See [data/README.md](data/README.md) and [PUBLICATION_REVIEW.md](PUBLICATION_REVIEW.md).

## Feature Engineering

The model uses inter-arrival time, temperature, humidity, first differences, absolute differences, and causal rolling means and standard deviations over the current and previous nine messages. `protocol` is one-hot encoded. Run identifiers, sequence numbers, timestamps, source filenames, and labels are not model inputs.

## Machine Learning Model

All experiments use a `RandomForestClassifier` with 400 trees, `random_state=42`, `class_weight="balanced_subsample"`, and `min_samples_leaf=2`. Numerical standardization is retained to match the manuscript pipeline, although scaling is not required by Random Forest trees.

## Experimental Scenarios

The reproducibility script evaluates MQTT only, OPC UA only, unified MQTT + OPC UA, MQTT to OPC UA transfer, and OPC UA to MQTT transfer. Protocol-specific and unified within-domain tests use run-separated 3/1/1 splits. Cross-protocol evaluation trains on split training runs of one protocol and samples a balanced evaluation set from the other protocol.

## Repository Structure

- `src/`: generation, protocol clients, validation, training, and evaluation code.
- `configs/`: MQTT and OPC UA run configurations with repository-relative paths.
- `data/`: protocol-independent synthetic source streams.
- `logs_stream/`: captured dataset used by the experiments.
- `results/figures/`: regenerated publication figures.
- `results/metrics/`: JSON/CSV reports, summary, and runtime measurements.
- `paper/`: editable English preprint source supplied with the project.

## Installation

Python 3.10 or newer is recommended.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

MQTT/OPC UA transport replay additionally requires locally configured services and locally generated certificates. It is not needed to reproduce classification from `logs_stream/`.

## Reproducing the Experiments

From the repository root:

```bash
python src/check_all_logs.py --dir logs_stream
python src/evaluate_publication.py --data-dir logs_stream --results-dir results --seed 42
```

The second command retrains every Random Forest model and regenerates metrics, confusion matrices, feature importance, runtime measurements, and environment information. Generated model binaries are ignored because they are reproducible and can be version-dependent.

## Results

Do not copy metrics manually. The authoritative generated table is `results/metrics/summary.csv`; class-wise reports are stored as both CSV and JSON.

## Figures

Each confusion matrix and the unified Top-10 feature-importance chart are generated in PNG and PDF. Normalized confusion matrices are provided as supplementary diagnostic figures.

## Data and Code Availability

The source code, synthetic dataset source files, feature-engineering pipeline, captured experiment data, and evaluation scripts used in this work are publicly available at:

**REPOSITORY_URL_TO_BE_ADDED_BEFORE_PUBLICATION**

Replace this exact placeholder in both the README and paper before publication.

## Citation

Citation metadata is provided in `CITATION.cff`. Add the final repository URL before release.

## Related Publication

An earlier version appeared as: A. Mabrouk, “Maschinelles Lernen zur Erkennung von Angriffen in industriellen Kommunikationsströmen (MQTT und OPC UA),” *Proceedings of IKAI@swf #5: 5. Iserlohner Konferenzseminar zur Angewandten Informatik*, South Westphalia University of Applied Sciences, March 2026.

## License

No license has been selected. Until the author adds one, no permission to reuse or redistribute the code is granted by default. See `PUBLICATION_REVIEW.md` for the manual decision required before publication.

## Author

Abdelwadoud Mabrouk
South Westphalia University of Applied Sciences
