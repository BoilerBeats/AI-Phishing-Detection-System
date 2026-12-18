# AI Phishing Detection System

A hybrid cybersecurity application that combines machine
learning, rule-based threat detection, and contextual
security analysis to identify potentially malicious emails.

Developed by Wade Brooks (BoilerBeats) as a cybersecurity
and artificial intelligence portfolio project.

## Project Overview

Traditional phishing detection techniques can struggle
with evolving social engineering tactics. This project
explores a hybrid approach that combines statistical
machine learning with explainable security indicators
to support email threat assessment.

## Key Features

- Machine learning email classification
- TF-IDF natural language processing
- Logistic regression classification
- Rule-based security analysis
- Hybrid threat scoring
- Business email compromise (BEC) detection
- Sender and reply-to domain analysis
- Suspicious URL detection
- Low, medium, and high risk classifications
- Explainable threat indicators
- Interactive Streamlit dashboard
- Automated regression testing

## Application Interface

![Application Interface](screenshots/interface.png)

## System Architecture

```mermaid
flowchart TD
    A[Email Input] --> B[Machine Learning Model]
    A --> C[Rule-Based Security Engine]
    B --> D[Hybrid Detection Engine]
    C --> D
    D --> E[Threat Classification]
    E --> F[Risk Score and Indicators]
    F --> G[Streamlit Dashboard]
```

## Machine Learning Performance

The dataset was cleaned before training to remove missing
values, duplicate email content, and conflicting labels.

The model uses TF-IDF vectorization and logistic regression
with balanced class weights and a stratified 80/20
training and testing split.

| Metric | Result |
|---|---:|
| Cleaned dataset | 17,521 emails |
| Training samples | 14,016 |
| Testing samples | 3,505 |
| Test accuracy | 98.17% |
| Phishing precision | 97.20% |
| Phishing recall | 97.94% |
| Phishing F1-score | 97.57% |
| Automated tests | 39 passed |

### Confusion Matrix

| Actual / Predicted | Safe | Phishing |
|---|---:|---:|
| Safe | 2,159 | 37 |
| Phishing | 27 | 1,282 |

These results represent the machine learning model's
performance on a held-out portion of the source dataset.
They do not establish equivalent real-world accuracy
for the complete hybrid detection system.

## Threat Assessment Examples

### High Risk

![High Risk](screenshots/high-risk.png)

### Medium Risk

![Medium Risk](screenshots/medium-risk.png)

### Low Risk

![Low Risk](screenshots/low-risk.png)

## Technologies

- Python 3.12
- scikit-learn
- pandas
- NumPy
- Streamlit
- Plotly
- Joblib
- pytest
- Git and GitHub

## Installation

Clone the repository:

```bash
git clone https://github.com/BoilerBeats/AI-Phishing-Detection-System.git
cd AI-Phishing-Detection-System
```

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Windows, activate the environment using:

```powershell
.venv\Scripts\Activate.ps1
```

## Dataset Preparation

Download the Phishing Email Detection dataset from Kaggle:

https://www.kaggle.com/datasets/subhajournal/phishingemails

Create a data directory and place the downloaded
Phishing_Email.csv file inside it.

```bash
mkdir -p data
python -m src.preprocess
python -m src.train_model
```

The training process generates the local machine learning
model required by the application.

## Launch the Application

```bash
python -m streamlit run app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

Open the local address displayed in the terminal.

## Automated Testing

After training the model, run:

```bash
python -m pytest -v
```

The project contains 39 automated tests covering email
analysis, security indicators, hybrid classification,
risk boundaries, and report generation.

## Security and Privacy

- Raw and processed datasets are excluded from Git.
- Locally trained model artifacts are excluded from Git.
- Virtual environments and temporary files are excluded.
- Users should avoid submitting confidential email content.
- Only load trusted serialized machine learning models.
- Threat classifications support human review and should
  not be treated as definitive security determinations.

## Known Limitations

- The model may produce false positives and false negatives.
- A legitimate lunch-related test email was incorrectly
  classified as medium risk during manual evaluation.
- The hybrid evidence score is heuristic rather than a
  calibrated probability of malicious activity.
- The hybrid system requires larger independent evaluations.
- Near-duplicate content and dataset-specific patterns may
  influence measured machine learning performance.
- This project is an educational prototype, not a replacement
  for enterprise email security controls.

## Future Development

- Independent dataset evaluation
- Improved false-positive reduction
- Probability calibration
- Email header authentication analysis
- Explainable AI enhancements
- Continuous integration and automated security testing
- Threat intelligence integration
- Model drift monitoring

## Dataset Attribution

Cyber Cop (subhajournal).
Phishing Email Detection. Kaggle.

https://www.kaggle.com/datasets/subhajournal/phishingemails

Kaggle lists the dataset under the GNU Lesser General
Public License family. Consult the original dataset
page for its applicable licensing requirements.

The dataset and trained model are not redistributed
with this repository.

## License

The project source code is licensed under the MIT License.
See LICENSE for details. Third-party datasets and
dependencies retain their respective licenses.

## Author

Wade Brooks (BoilerBeats)

Cybersecurity | Artificial Intelligence | Data Analytics

GitHub: https://github.com/BoilerBeats

## Project Status

Version 1.0 - Educational cybersecurity portfolio project.
