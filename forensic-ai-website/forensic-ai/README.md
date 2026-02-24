# ForensIQ — AI Document Forgery Analysis System

**Enterprise-grade forensic document verification using CNN deep learning, cryptographic hashing, and blockchain immutability.**

---

## Project Structure

```
forensic-ai/
├── index.html                          ← Main frontend (open this in browser)
├── static/
│   ├── css/main.css                    ← All styles (dark forensic theme)
│   └── js/main.js                      ← Interactive demo simulation
├── backend/
│   ├── flask_services/
│   │   └── app.py                      ← Flask microservice (forensic APIs)
│   └── django_app/
│       └── django_backend.py           ← Django (auth, audit, workflow)
├── requirements.txt                    ← All Python dependencies
└── README.md
```

---

## Quick Start (Frontend Only — Demo Mode)

Simply open `index.html` in any modern browser. The demo simulation is fully functional with no backend required.

---

## Full Stack Setup

### 1. Install Python Dependencies
```bash
pip install -r requirements.txt
```

### 2. Install Tesseract OCR (for text analysis)
```bash
# Ubuntu/Debian
sudo apt-get install tesseract-ocr

# macOS
brew install tesseract

# Windows
# Download installer from: https://github.com/UB-Mannheim/tesseract/wiki
```

### 3. Start Flask Microservice (Port 5001)
```bash
cd backend/flask_services
python app.py
```

### 4. Set Up Django (Port 8000)
```bash
# Create Django project
django-admin startproject forensiq_project
cd forensiq_project
python manage.py startapp forensiq_app

# Copy models/views from django_backend.py into the app
# Apply migrations
python manage.py makemigrations
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver 0.0.0.0:8000
```

### 5. Serve Frontend
```bash
# From project root
python -m http.server 8080
# Open: http://localhost:8080
```

---

## API Endpoints (Flask Microservice)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Service health check |
| POST | `/api/analyze` | Submit document for full forensic analysis |
| GET | `/api/verify/<hash>` | Verify document hash against blockchain ledger |
| GET | `/api/ledger` | View full immutable audit ledger |
| GET | `/api/report/<ref_id>` | Generate court-ready report |

### Example: Analyze a Document
```bash
curl -X POST http://localhost:5001/api/analyze \
  -F "file=@document.pdf"
```

### Example Response
```json
{
  "reference_id": "REF-202403-FF-A3F2",
  "document_hash": "a3f8c2d1e9b047523cf810de...",
  "verdict": {
    "verdict": "MANIPULATED",
    "confidence_percent": 92.0,
    "weighted_score": 0.92,
    "explainability": [...]
  },
  "blockchain": {
    "committed": true,
    "block_id": 1847203,
    "block_hash": "f3a2b1c9d8e7..."
  }
}
```

---

## Forensic Modules

| Module | Technology | Detects |
|--------|-----------|---------|
| Metadata Analysis | ExifRead, Python stdlib | Timestamp tampering, software traces |
| Image Forensics | OpenCV, PIL, CNN | Clone regions, ELA anomalies, splicing |
| Signature Analysis | PIL, NumPy | Stroke uniformity, slant deviation, tremor |
| Text & OCR | Tesseract, NLTK | Font inconsistency, inserted text, outliers |

---

## Security Architecture

- **SHA-256** cryptographic hashing on every document
- **Blockchain ledger** (local simulation, pluggable to Ethereum/Hyperledger)
- **JWT authentication** for all API endpoints
- **Audit trail** for every action (Django middleware)
- **Zero data retention** — files deleted after analysis
- **AES-256 ready** for at-rest encryption in production

---

## Compliance

- ISO/IEC 27001 aligned architecture
- GDPR: No PII retained post-analysis
- SOC 2 Type II ready
- NIST Cybersecurity Framework aligned

---

## Technology Stack

```
Frontend:   HTML5 + CSS3 + Vanilla JS (IBM Plex font family)
Backend:    Flask 3.0 (microservices) + Django 5.0 (platform)
AI/ML:      PyTorch CNN, scikit-learn, XGBoost
Forensics:  OpenCV, Pillow, Tesseract OCR, ExifRead
Security:   SHA-256, JWT, AES-256, TLS 1.3
Blockchain: Local JSON ledger (pluggable to Ethereum/Hyperledger)
Database:   SQLite (demo), PostgreSQL (production)
```

---

## Disclaimer

This system is designed for authorized forensic use by law enforcement, financial institutions, insurance companies, and government agencies. Results should be reviewed by a qualified forensic examiner before use in legal proceedings. The AI-assisted analysis provides evidentiary support, not a definitive legal conclusion.
