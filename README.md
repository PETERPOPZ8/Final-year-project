# ScamShield AI — AI-Powered Scam and Phishing Detection System

## Introduction
ScamShield AI is a full-stack web application that uses supervised Machine Learning models to detect potential scams and phishing attempts across **URLs**, **text/SMS messages**, and **emails**. It pairs a responsive dashboard and interactive scanner UI with a Flask REST API, MySQL persistence, CSRF protection, rate limiting, and explainable risk indicators.

## Abstract
Online phishing links, deceptive SMS alerts (fake prizes, lottery lures, OTP theft, banking/KYC scams), and fraudulent emails remain primary vectors for credential theft and financial fraud. ScamShield AI addresses this by training three separate scikit-learn pipelines—combining structural URL feature extraction with character/word TF-IDF representations—to classify inputs into `Safe/Legitimate`, `Suspicious`, `Scam/Phishing`, or `Uncertain` when model confidence is below a configurable threshold. All authenticated user scans are recorded in MySQL for analytics, filtering, and auditability.

## Objectives
1. Detect scam and phishing patterns across three channels (URL, Message, Email) using trained ML classifiers rather than static keyword-only rules.
2. Inspect URLs strictly via lexical and structural syntax without ever visiting or fetching submitted URLs.
3. Provide transparent confidence percentages, risk levels, explainable indicators, and an `Uncertain` fallback with an indicative-only disclaimer.
4. Secure user accounts with Werkzeug password hashing, HTTP-only session cookies, CSRF tokens, rate limiting, ownership enforcement, and token-based password reset via SMTP.
5. Persist scan history and statistics per user in MySQL with interactive Chart.js visualizations.

## Key Features
- **Authentication & Security**: Registration with live password strength meter, login with Remember Me, show/hide password toggles, expiring single-use password reset tokens via SMTP, CSRF protection on every state-changing request, rate limiting, and XSS-safe rendering.
- **URL Scam Detection**: Structural features (length, HTTPS indicator—never treated as proof of safety, IP host, Punycode, subdomains, suspicious TLDs, shorteners, entropy, lure keywords) + character n-gram TF-IDF.
- **Message Scam Detection**: Text cleaning, stopword removal, and 1–2 gram TF-IDF covering fake prizes, lottery lures, payment requests, OTP theft, banking scams, and phishing links.
- **Email Phishing Detection**: Analyzes sender, subject, and body with TF-IDF ML without falsely claiming SPF/DKIM/DMARC sender verification.
- **Dashboard & History**: Real-time database totals (`Total`, `Safe`, `Suspicious/Uncertain`, `Scam/Phishing`), Chart.js Doughnut & Bar charts, search/type/prediction filters, detailed result reports, and per-user record deletion.
- **Profile & Settings**: View account creation date, edit name/email/phone, update notification preferences, toggle light/dark theme, change password, and permanently delete account (`ON DELETE CASCADE`).

## Technologies Used
- **Backend**: Python 3.14, Flask, Flask-SQLAlchemy, Flask-Limiter, Werkzeug, SQLAlchemy, MySQL Connector (`mysql-connector-python`), python-dotenv, Gunicorn / Waitress
- **Machine Learning**: scikit-learn (`1.8.0`), Pandas, NumPy, SciPy, Joblib, NLTK (with built-in English stopwords fallback)
- **Database**: MySQL 8.0 (`scam_detection_db`)
- **Frontend**: HTML5, CSS3, Vanilla JavaScript (Fetch API), Chart.js 4
- **Testing**: pytest

## Architecture
```text
Browser (frontend/*.html + js/app.js + css/style.css + Chart.js)
   │  HTTPS / Fetch API + X-CSRF-Token + Session Cookie
   ▼
Flask App Factory (backend/app.py)
   ├── Routes: auth.py, detection.py, dashboard.py, profile.py, feedback.py
   ├── Services: auth_service.py, detection_service.py, validation.py
   ├── ML Inference: backend/ml/predict.py -> saved_models/*.joblib
   └── ORM Layer: backend/models.py (SQLAlchemy) ──▶ MySQL (scam_detection_db)
```

## Database Structure (`database/schema.sql`)
- `users(id, full_name, email, phone, password_hash, email_notifications, security_alerts, scan_notifications, created_at)`
- `scan_history(id, user_id, scan_type, input_content, prediction, risk_level, confidence_score, indicators_json, explanation, scanned_at)` — `FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE`
- `password_reset_tokens(id, user_id, token_hash, expires_at, used_at, created_at)` — `ON DELETE CASCADE`
- `feedback(id, user_id, scan_id, feedback_type, comments, created_at)` — `ON DELETE CASCADE`
- `contact_messages(id, name, email, subject, message, created_at)`

## Machine Learning Workflow & Evaluation Results
Each pipeline splits its prepared dataset 80/20 (stratified) and compares **Logistic Regression** (`class_weight="balanced"`) against **Random Forest** (`class_weight="balanced_subsample"`), selecting the model with the highest F1-score and Recall:

| Pipeline | Dataset | Train / Test | Model | Accuracy | Precision | Recall | F1 | Confusion Matrix `[[TN, FP], [FN, TP]]` |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **URL** | `url_dataset.csv` | 32,000 / 8,000 | **Logistic Regression (Selected)** | **0.9564** | **0.9672** | **0.9447** | **0.9559** | `[[3872, 128], [221, 3779]]` |
| **URL** | `url_dataset.csv` | 32,000 / 8,000 | Random Forest | 0.9306 | 0.9475 | 0.9117 | 0.9293 | `[[3798, 202], [353, 3647]]` |
| **Message** | `message_dataset.csv` | 18,620 / 4,655 | **Logistic Regression (Selected)** | **0.9697** | 0.9570 | **0.9501** | **0.9535** | `[[3067, 65], [76, 1447]]` |
| **Message** | `message_dataset.csv` | 18,620 / 4,655 | Random Forest | 0.9504 | 0.9681 | 0.8772 | 0.9204 | `[[3088, 44], [187, 1336]]` |
| **Email** | `email_dataset.csv` | 4,221 / 1,056 | **Logistic Regression (Selected)** | **0.9886** | **0.9780** | **0.9780** | **0.9780** | `[[777, 6], [6, 267]]` |
| **Email** | `email_dataset.csv` | 4,221 / 1,056 | Random Forest | 0.9754 | 0.9696 | 0.9341 | 0.9515 | `[[775, 8], [18, 255]]` |

### Decision Thresholds (`backend/ml/predict.py`)
- `Scam/Phishing` (`High` risk): scam probability $\ge 70\%$
- `Suspicious` (`Medium` risk): scam probability between $58\%$ and $70\%$
- `Uncertain` (`Uncertain`): model confidence $< 58\%$ (scam probability between $42\%$ and $58\%$)
- `Safe/Legitimate` (`Low` risk): scam probability $\le 42\%$ (safe confidence $\ge 58\%$)

## Installation & Setup (VS Code)

1. **Install Python dependencies**:
   ```powershell
   python -m pip install -r backend/requirements.txt
   ```
2. **Configure environment variables**:
   Copy `backend/.env.example` to `backend/.env` and fill in your MySQL credentials (`DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`), a strong `SECRET_KEY`, and optional `SMTP_*` settings for password resets.
   *(For quick local testing without MySQL credentials, set `DATABASE_URL=sqlite:///scamshield.db` in `backend/.env`.)*
3. **Initialize MySQL database**:
   ```powershell
   mysql -u root -p < database/schema.sql
   ```
4. **Download datasets & train ML models** *(already executed in this workspace; re-run anytime to retrain)*:
   ```powershell
   python backend/ml/download_datasets.py
   python backend/ml/train_url_model.py
   python backend/ml/train_text_model.py
   ```
5. **Run the application in VS Code**:
   ```powershell
   python -m backend.app
   ```
   Open `http://127.0.0.1:5000` in your browser.
   For Windows production-like serving:
   ```powershell
   python -m waitress --host=127.0.0.1 --port=5000 backend.app:app
   ```
6. **Run automated tests**:
   ```powershell
   python -m pytest -v
   ```

## API Reference
| Method & Path | Auth | CSRF | Description |
| :--- | :---: | :---: | :--- |
| `GET /api/health` | No | No | Database connectivity status |
| `GET /api/csrf-token` | No | No | Issue/fetch session CSRF token |
| `POST /api/register` | No | Yes | Register new user (Werkzeug hash) |
| `POST /api/login` | No | Yes | Authenticate user & start session (`remember_me`) |
| `POST /api/logout` | Session | Yes | Clear user session |
| `GET /api/auth/me` | Session | No | Current user session status |
| `POST /api/forgot-password` | No | Yes | Send single-use reset email if SMTP configured |
| `POST /api/reset-password` | No | Yes | Consume single-use token & update password |
| `POST /api/detect/url` | Session | Yes | ML URL detection (no external fetch) |
| `POST /api/detect/message` | Session | Yes | ML message scam detection |
| `POST /api/detect/email` | Session | Yes | ML email phishing detection |
| `GET /api/dashboard` | Session | No | User stats, Chart.js datasets, recent 8 scans |
| `GET /api/history` | Session | No | Filterable user scan history (`q`, `type`, `prediction`) |
| `GET /api/history/<id>` | Session | No | Single owned scan detail |
| `DELETE /api/history/<id>` | Session | Yes | Delete owned scan record |
| `GET / PUT / DELETE /api/profile` | Session | PUT/DEL | View, update, or delete own account |
| `POST /api/profile/change-password` | Session | Yes | Verify current password & set new password |
| `POST /api/feedback` | Session | Yes | Submit feedback on an owned scan |
| `POST /api/contact` | No | Yes | Submit landing page contact message |

## Deployment Guide (Render / Railway with Gunicorn)
1. Provision a managed MySQL database (e.g., Railway MySQL, PlanetScale, or Aiven) and apply `database/schema.sql`.
2. Set environment variables in the host dashboard:
   - `FLASK_ENV=production`
   - `SECRET_KEY=<strong-random-hex>`
   - `SESSION_COOKIE_SECURE=true`
   - `APP_BASE_URL=https://your-app-domain.com`
   - `DATABASE_URL=mysql+mysqlconnector://<user>:<password>@<host>:<port>/scam_detection_db` (or `DB_HOST`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`, `DB_PORT`)
   - Optional SMTP variables (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`)
3. Build command:
   ```bash
   pip install -r backend/requirements.txt && python backend/ml/download_datasets.py && python backend/ml/train_url_model.py && python backend/ml/train_text_model.py
   ```
4. Start command (also defined in `Procfile`):
   ```bash
   gunicorn -w 2 -b 0.0.0.0:$PORT backend.app:app
   ```

## Screenshots
*(Add screenshots of your running application here after testing locally:)*
- `docs/screenshots/home.png` — Landing page
- `docs/screenshots/dashboard.png` — Dashboard with Chart.js analytics and scan history
- `docs/screenshots/detection-result.png` — Detection result report

## Future Enhancements
- Real DNS/SPF/DKIM/DMARC header parsing for raw `.eml` uploads
- Asynchronous background job queue for batch URL/email scanning
- Periodic model retraining pipeline driven by verified user feedback
- Multi-language scam text detection
