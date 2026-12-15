# Datasets Guide

This directory stores the public labeled datasets used to train the three ScamShield AI machine learning pipelines (`url`, `message`, and `email`).

## Automated Download
Run the dataset downloader from the project root:
```bash
python backend/ml/download_datasets.py
```

## Sources & Expected Schemas

1. **URL Phishing & Scam Dataset (`datasets/url_dataset.csv`)**
   - **Source**: Hugging Face [`ealvaradob/phishing-dataset`](https://huggingface.co/datasets/ealvaradob/phishing-dataset) (`urls.json`)
   - **Prepared Rows**: 821,399 deduplicated URLs (`0`: 435,213 legitimate, `1`: 386,186 phishing/scam)
   - **Expected Columns**: `url` (string), `label` (`0` = legitimate, `1` = phishing/scam)

2. **SMS & Message Scam Dataset (`datasets/message_dataset.csv`)**
   - **Sources**:
     - [UCI SMS Spam Collection](https://archive.ics.uci.edu/ml/machine-learning-databases/00228/smsspamcollection.zip) (`SMSSpamCollection`)
     - Hugging Face [`ealvaradob/phishing-dataset`](https://huggingface.co/datasets/ealvaradob/phishing-dataset) (`texts.json`)
   - **Prepared Rows**: 23,275 deduplicated messages (`0`: 15,659 legitimate, `1`: 7,616 scam/spam)
   - **Expected Columns**: `text` (string), `label` (`0` = legitimate, `1` = scam/spam), `source` (string)

3. **Email Phishing & Spam Dataset (`datasets/email_dataset.csv`)**
   - **Source**: [SpamAssassin Public Corpus CSV](https://raw.githubusercontent.com/chloeoxe/spam-email-detector/master/completeSpamAssassin.csv) (`completeSpamAssassin.csv`)
   - **Prepared Rows**: 5,277 deduplicated emails (`0`: 3,913 legitimate, `1`: 1,364 phishing/spam)
   - **Expected Columns**: `text` (string), `label` (`0` = legitimate, `1` = phishing/spam), `source` (string)
