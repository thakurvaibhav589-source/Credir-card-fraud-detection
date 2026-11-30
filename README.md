# Credit Card Fraud Detection System

Phase 1 covers dataset handling, leakage-safe preprocessing, model comparison, and evaluation. Phase 2 adds a Flask prediction API and SQLite transaction history. Phase 3 adds the responsive dashboard, prediction form, interactive charts, and history view.

## Dataset

Use the public **Credit Card Fraud Detection** dataset (European card transactions, September 2013), commonly distributed on Kaggle. Download `creditcard.csv` yourself and place it at `data/creditcard.csv`. The dataset has `Time`, `Amount`, anonymized features `V1`–`V28`, and binary target `Class` (`0` legitimate, `1` fraud). The dataset is not included in this repository.

`data/sample_transactions.csv` contains five clearly illustrative rows for demonstrating the expected schema. It is not real transaction data and is too small to train a useful model. Final Phase 1 evaluation is run on `data/creditcard.csv`, never on these sample rows.

## Setup and run

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m src.train_model --data data/creditcard.csv
```

Outputs:

- `models/logistic_regression.joblib` and `models/random_forest.joblib`: both fitted candidate pipelines.
- `models/best_model.joblib`: candidate with the higher held-out PR-AUC.
- `reports/evaluation.json`: metrics, per-class reports, class counts, and confusion matrices for both candidates.
- `reports/*_confusion_matrix.csv`: labeled confusion matrices for each candidate.

## What the training script does

It validates required columns, numeric values, missing values, and both class labels. Exact duplicate rows are counted and removed from the in-memory modeling frame before splitting, so identical records cannot straddle train/test; the original CSV is never edited. It creates one stratified train/test split (80/20 by default), then fits all preprocessing and model parameters using the training partition only. `Time` and `Amount` are median-imputed and standardized inside each scikit-learn pipeline; anonymized `V` columns are median-imputed. This pipeline structure prevents test-set statistics leaking into training. No resampling is used: Logistic Regression uses `class_weight="balanced"`, and Random Forest uses `class_weight="balanced_subsample"`.

Models are compared by **PR-AUC** because fraud is the minority class. Precision, recall, F1-score, ROC-AUC, PR-AUC, and a confusion matrix (rows/columns ordered legitimate then fraud) are reported on the held-out test set. Accuracy is omitted because it can look deceptively high when almost all transactions are legitimate. This is a teaching baseline, not a production fraud system; the score from `predict_proba` should not be treated as a calibrated financial risk estimate.

## Phase 2: Flask API and SQLite

Install dependencies with the setup steps above, then start the backend from the project root:

```powershell
python app.py
```

The app loads the already-trained `models/random_forest.joblib` pipeline (including its preprocessing) and creates `instance/fraud_detection.db` automatically. It does not retrain the model or update the Phase 1 evaluation files.

### API endpoints

- `GET /api/health` — confirms the service and 30-feature model are loaded.
- `POST /api/predict` — accepts a JSON object with exactly `Time`, `Amount`, and `V1` through `V28`; returns the `Fraud` or `Legitimate` label and fraud probability as a fraction and percentage. Successful predictions are stored with a UTC timestamp and all submitted features.
- `GET /api/transactions?limit=50&offset=0` — returns newest predictions first. `limit` is 1–200 and `offset` is zero or greater.
- `GET /api/demo-samples/legitimate` or `/api/demo-samples/fraudulent` — loads a real example from `data/creditcard.csv`. The response contains the 30 model inputs and a short-lived token; the `Class` label stays server-side until the same sample has been predicted.

Prediction request example (include all 30 feature values):

```json
{
  "Time": 0,
  "Amount": 12.5,
  "V1": -1.2, "V2": 0.8, "V3": 0.1, "V4": 0.2,
  "V5": -0.3, "V6": 0.05, "V7": 0.1, "V8": 0.02,
  "V9": 0.15, "V10": -0.1, "V11": 0.2, "V12": -0.05,
  "V13": 0.12, "V14": -0.08, "V15": 0.04, "V16": 0.1,
  "V17": -0.02, "V18": 0.05, "V19": 0.11, "V20": 0.01,
  "V21": -0.03, "V22": 0.08, "V23": 0.02, "V24": 0.04,
  "V25": -0.01, "V26": 0.02, "V27": 0.01, "V28": 0
}
```

The API validates the full feature schema and finite numeric values, rejects negative `Time` or `Amount`, and uses parameterized SQLite queries. These predictions are for an educational demonstration; model scores are not calibrated real-world risk estimates.

## Phase 3: Frontend

Open `http://127.0.0.1:5000` while `python app.py` is running. The dashboard totals and charts come from `/api/analytics`, which aggregates the local SQLite prediction history. The transaction table uses the real `/api/transactions` endpoint; it supports pagination and page filtering. The analysis form sends exactly the 30 trained features to `/api/predict` and displays the returned class and fraud probability. Its legitimate and fraudulent demo buttons fetch actual CSV records and reveal the true dataset label only after prediction. Chart.js and the Manrope/DM Sans fonts are loaded from public CDNs, so those visual assets require an internet connection; the Flask API and prediction form run locally.

## Pre-transaction model data preparation

The new human-readable pipeline uses the Sparkov-generated Kaggle release `kartik2112/fraud-detection`, expected as `fraudTrain.csv` and `fraudTest.csv`. Put those files in `data/raw/`; do not replace `data/creditcard.csv`. Run the preparation/audit step with:

```powershell
python -m src.pretransaction.pipeline --train data/raw/fraudTrain.csv --test data/raw/fraudTest.csv
```

The pipeline validates the source schema and target, strips the fraud marker from merchant strings, derives strictly past-only customer features, uses card numbers only in memory to group history, drops raw identifiers and personal fields from output, and creates chronological train/validation/test CSVs plus `audit.json` under `data/prepared/pretransaction/`. Home/reference coordinates are distinguished from merchant coordinates; this dataset does not contain live GPS. Payment mode and device status are absent and are not model features. Review the audit counts, class distributions, and date boundaries before training. This command prepares data only; it does not train a model.

After reviewing `data/prepared/pretransaction/audit.json` and confirming the schema, identifier removal, class counts, and chronological boundaries, train and evaluate the separate pre-transaction candidates with:

```powershell
python -m src.pretransaction.model --prepared data/prepared/pretransaction --models models --reports reports/pretransaction
```

This compares class-weighted Logistic Regression and Random Forest using validation PR-AUC, calibrates probabilities and selects a threshold on validation only, then evaluates the selected candidate once on the later test partition. It writes `models/pretransaction_risk_v1.joblib`, `reports/pretransaction/evaluation_v1.json`, and validation/test prediction CSVs. The report keeps ML fraud probability separate from a 0�100 behavioral anomaly heuristic; that heuristic is not a probability and is unavailable for users with fewer than five prior transactions. The Sparkov data is synthetic, so these results are educational and are not real-world payment validation. The existing PCA-based model, reports, and Flask interface are not changed by this command.

## Pre-transaction risk assessment

The trained human-readable model is served alongside the legacy 30-feature PCA demo. Start the app with `python app.py`, open the Risk assessment view, create or select a profile, then enter amount, merchant, category, transaction time, and optional declared location/payment/device context. No card number, CVV, PIN, or OTP is accepted. The declared location is informational and is not GPS; payment mode and device status are persisted as context but are not model features. The training dataset provides home/reference and merchant coordinates, not live transaction coordinates, so the unavailable distance feature is handled by the model pipeline's training-fitted imputer.

The API routes are `GET/POST /api/pretransaction/profiles`, `POST /api/pretransaction/assess`, `GET /api/pretransaction/history?profile_id=...`, and `GET /api/pretransaction/analytics?profile_id=...`. Each saved analysis stores its entered context and both risk outputs. Derived behavior uses only earlier saved analyses for that profile; equal-time entries do not count as prior events. New profiles receive an unavailable anomaly score until five earlier transactions exist. ML probability and behavioral anomaly score are distinct fields. Recommendation bands are educational decision support only; the app does not connect to payment rails or authorize/block a payment.

Profile identifiers are random and each profile's histories and aggregate statistics are isolated in application queries. This local college demonstration has no login/authentication layer, so profile IDs should not be treated as secure access credentials. The original PCA workflow remains available under **Legacy PCA demo**, with its original model and stored records intact.

For the viva: the model's Fraud/Legitimate class follows the threshold chosen on the chronological validation set for F1; ML probability remains a separate output. The display recommendation uses simple educational bands: High when ML probability is at least 25% or anomaly is at least 70; Medium when ML probability is at least 5% or anomaly is at least 40; otherwise Low. These bands are configurable demonstration rules, not calibrated bank policy. Profile history records assessments saved in Sentinel; without payment-gateway integration, they do not prove that a payment was completed.

## Accounts, onboarding, and profile security

The authenticated Sentinel UI provides three registration steps, live password-strength feedback, login/logout confirmation, account settings, password changes, profile pictures, and a personalized dashboard. Argon2id password hashes are stored; submitted passwords and confirmation values are never persisted. Spending range, preferred categories, city, phone, and avatar are profile metadata and do not enter the ML feature builder.

The account API is under `/api/v2`: `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `GET /auth/csrf`, `POST /auth/forgot-password`, `POST /auth/reset-password`, `POST /auth/change-password`, `PATCH /profile/settings`, and the authenticated pre-transaction dashboard/history/assessment routes. Mutating routes require the session CSRF token in `X-CSRF-Token`. Authenticated account routes derive their profile from the server session and reject client-supplied profile IDs. Login attempts are rate-limited by account identifier and remote address. Sessions have a 12-hour maximum lifetime, are recorded server-side by token hash, and can be revoked on logout or password change.

Database initialization uses additive SQLite migrations. Existing anonymous demo profiles remain unowned and are not automatically attached to new accounts. Account histories are filtered through the authenticated user's owned profile. Legacy PCA routes, model files, and their existing stored records remain available separately.

Profile images are limited to 2 MB, decoded and re-encoded as JPEG, stored under `instance/uploads/avatars/` (outside `static/`), and served only to the owning signed-in account. The generated file name is random; the uploaded file name is not used as a storage path.

### Local security configuration

Create a stable secret for signed session cookies and configure SMTP to deliver password-reset links. Example PowerShell variables (replace the placeholders with private values):

```powershell
$env:SENTINEL_SECRET_KEY = "a-long-random-secret-value"
$env:SENTINEL_PUBLIC_BASE_URL = "http://127.0.0.1:5000"
$env:SENTINEL_SMTP_HOST = "smtp.example.com"
$env:SENTINEL_SMTP_PORT = "587"
$env:SENTINEL_SMTP_USERNAME = "sentinel@example.com"
$env:SENTINEL_SMTP_PASSWORD = "your-mail-app-password"
$env:SENTINEL_SMTP_FROM = "sentinel@example.com"
python app.py
```

Without SMTP configuration, forgot-password requests still return the same generic response for known and unknown emails, but no recovery email can be delivered. Reset tokens are random, one-time, stored only as hashes, expire after 30 minutes, and are placed in the URL fragment so the token is not sent in HTTP requests or referrer headers. For HTTPS deployments, set `SENTINEL_COOKIE_SECURE=1`; local `http://127.0.0.1` development uses a non-Secure cookie. The development secret is ephemeral if `SENTINEL_SECRET_KEY` is omitted, so sessions will not survive an app restart.

Run all regression and authentication tests with:

```powershell
python -m unittest discover -s tests -v
```
## Application Screenshots

### Login Page
![Sentinel Login Page](screenshots/login.png)
### Main Dashboard
![Sentinel Dashboard](screenshots/dashboard.png)