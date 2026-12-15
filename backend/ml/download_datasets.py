"""Download public labeled datasets for URL, message, and email scam/phishing detection."""

import io
import json
import zipfile
from pathlib import Path

try:
    import nltk
except Exception:
    nltk = None
import pandas as pd
import requests

ROOT_DIR = Path(__file__).resolve().parents[2]
DATASETS_DIR = ROOT_DIR / "datasets"

SOURCES = {
    "sms_uci_zip": "https://archive.ics.uci.edu/ml/machine-learning-databases/00228/smsspamcollection.zip",
    "hf_urls_json": "https://huggingface.co/datasets/ealvaradob/phishing-dataset/resolve/main/urls.json",
    "hf_texts_json": "https://huggingface.co/datasets/ealvaradob/phishing-dataset/resolve/main/texts.json",
    "hf_emails_json": "https://huggingface.co/datasets/ealvaradob/phishing-dataset/resolve/main/emails.json",
    "spamassassin_csv": "https://raw.githubusercontent.com/chloeoxe/spam-email-detector/master/completeSpamAssassin.csv",
}


def download_nltk_data() -> None:
    if nltk is None:
        print("[INFO] NLTK unavailable (blocked _regex extension); using built-in English stopwords.")
        return
    for pkg in ("stopwords", "punkt"):
        try:
            nltk.download(pkg, quiet=True)
        except Exception as exc:
            print(f"[WARN] NLTK download failed for {pkg}: {exc}")


def download_file(url: str, dest: Path, timeout: int = 90) -> bool:
    print(f"Downloading {url} -> {dest.name} ...")
    try:
        resp = requests.get(url, timeout=timeout, stream=True)
        resp.raise_for_status()
        with open(dest, "wb") as f:
            for chunk in resp.iter_content(chunk_size=65536):
                if chunk:
                    f.write(chunk)
        print(f"  Saved {dest.name} ({dest.stat().st_size:,} bytes)")
        return True
    except Exception as exc:
        print(f"  [WARN] Failed to download {url}: {exc}")
        return False


def prepare_sms_dataset() -> None:
    zip_path = DATASETS_DIR / "smsspamcollection.zip"
    rows = []

    if download_file(SOURCES["sms_uci_zip"], zip_path):
        with zipfile.ZipFile(zip_path, "r") as zf:
            with zf.open("SMSSpamCollection") as f:
                raw = io.TextIOWrapper(f, encoding="utf-8", errors="replace")
                for line in raw:
                    parts = line.rstrip("\n").split("\t", 1)
                    if len(parts) == 2:
                        lbl = 1 if parts[0].strip().lower() == "spam" else 0
                        rows.append({"text": parts[1].strip(), "label": lbl, "source": "uci_sms"})

    # Also fetch Hugging Face phishing texts (covers smishing, OTP, banking, package scams)
    texts_json = DATASETS_DIR / "hf_texts.json"
    if download_file(SOURCES["hf_texts_json"], texts_json):
        try:
            data = json.loads(texts_json.read_text(encoding="utf-8"))
            for item in data:
                txt = str(item.get("text", "")).strip()
                lbl = int(item.get("label", 0))
                if txt:
                    rows.append({"text": txt, "label": lbl, "source": "hf_phishing_texts"})
        except Exception as exc:
            print(f"  [WARN] Could not parse {texts_json.name}: {exc}")

    if rows:
        df = pd.DataFrame(rows).drop_duplicates(subset=["text"]).reset_index(drop=True)
        out = DATASETS_DIR / "message_dataset.csv"
        df.to_csv(out, index=False)
        print(f"  Prepared {out.name}: {len(df):,} rows | class counts={df['label'].value_counts().to_dict()}")


def prepare_url_dataset() -> None:
    urls_json = DATASETS_DIR / "hf_urls.json"
    if not download_file(SOURCES["hf_urls_json"], urls_json):
        return
    try:
        data = json.loads(urls_json.read_text(encoding="utf-8"))
        rows = []
        for item in data:
            u = str(item.get("text") or item.get("url") or "").strip()
            lbl = item.get("label")
            if u and lbl is not None:
                rows.append({"url": u, "label": int(lbl)})
        df = pd.DataFrame(rows).drop_duplicates(subset=["url"]).reset_index(drop=True)
        out = DATASETS_DIR / "url_dataset.csv"
        df.to_csv(out, index=False)
        print(f"  Prepared {out.name}: {len(df):,} rows | class counts={df['label'].value_counts().to_dict()}")
    except Exception as exc:
        print(f"  [WARN] Could not parse {urls_json.name}: {exc}")


def prepare_email_dataset() -> None:
    rows = []
    sa_csv = DATASETS_DIR / "completeSpamAssassin.csv"
    if download_file(SOURCES["spamassassin_csv"], sa_csv):
        try:
            df_sa = pd.read_csv(sa_csv)
            text_col = "Body" if "Body" in df_sa.columns else df_sa.columns[1]
            label_col = "Label" if "Label" in df_sa.columns else df_sa.columns[-1]
            for _, r in df_sa.iterrows():
                txt = str(r.get(text_col, "")).strip()
                if txt and txt.lower() != "nan":
                    rows.append({"text": txt, "label": int(r.get(label_col, 0)), "source": "spamassassin"})
        except Exception as exc:
            print(f"  [WARN] Could not parse {sa_csv.name}: {exc}")

    emails_json = DATASETS_DIR / "hf_emails.json"
    if download_file(SOURCES["hf_emails_json"], emails_json):
        try:
            data = json.loads(emails_json.read_text(encoding="utf-8"))
            for item in data:
                txt = str(item.get("text", "")).strip()
                lbl = item.get("label")
                if txt and lbl is not None:
                    rows.append({"text": txt, "label": int(lbl), "source": "hf_phishing_emails"})
        except Exception as exc:
            print(f"  [WARN] Could not parse {emails_json.name}: {exc}")

    if rows:
        df = pd.DataFrame(rows).drop_duplicates(subset=["text"]).reset_index(drop=True)
        out = DATASETS_DIR / "email_dataset.csv"
        df.to_csv(out, index=False)
        print(f"  Prepared {out.name}: {len(df):,} rows | class counts={df['label'].value_counts().to_dict()}")


def main() -> None:
    DATASETS_DIR.mkdir(parents=True, exist_ok=True)
    download_nltk_data()
    prepare_url_dataset()
    prepare_sms_dataset()
    prepare_email_dataset()


if __name__ == "__main__":
    main()
