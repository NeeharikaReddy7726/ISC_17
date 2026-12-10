# QR Shield – AI-Powered Secure QR Code Scanner

An intelligent QR code security scanner that detects phishing URLs using Machine Learning and protects sensitive scan data through applied cryptography and secure authentication.

QR Shield is a security-focused web application designed to identify malicious URLs hidden inside QR codes, commonly known as QR phishing or quishing. It combines Machine Learning, Computer Vision, Cryptography, and Information Security to provide a secure QR scanning and analysis experience.

Instead of directly opening decoded URLs, QR Shield inspects them in a controlled environment, evaluates their phishing risk, and securely stores scan history.

## Key Features

### 1. Machine Learning-Based Phishing Detection
- Uses a Random Forest Classifier trained on 6,000 URLs.
- Extracts 14 lexical URL features to identify suspicious patterns.
- Calculates phishing probabilities using `predict_proba()`.
- Classifies URLs into Safe, Suspicious, and High Risk categories.
- Generates heuristic security warnings to explain potential threats.

### 2. Secure QR Code Decoding
- Decodes QR codes using OpenCV.
- Supports PNG, JPG, JPEG, and WEBP images.
- Uses grayscale conversion and Otsu thresholding as a fallback for difficult images.
- Processes uploaded images in memory.
- Enforces a maximum upload size of 5 MB.

### 3. Applied Cryptography
- **SHA-256:** Generates URL fingerprints for duplicate scan detection.
- **AES-256-GCM:** Encrypts decoded URLs before storing them in the database.
- Uses unique 96-bit cryptographic nonces and 128-bit authentication tags.
- Ensures confidentiality and integrity of stored scan data.

### 4. Authentication and Authorization
- JWT-based authentication.
- Argon2id password hashing.
- Protected API endpoints.
- User-specific scan history.
- Anti-IDOR protection to prevent unauthorized access to other users' records.

### 5. Zero-Click Security
- Decoded URLs are displayed as non-clickable text.
- No automatic navigation to scanned destinations.
- No DNS resolution or outbound HTTP requests to target URLs during scanning and classification.
- Users can inspect suspicious URLs before deciding what to do.

## System Architecture

QR Shield follows a modular three-tier architecture.

| Layer | Technologies | Responsibility |
|---|---|---|
| Frontend | React, Vite, Tailwind CSS | User interface, QR upload and scan results |
| Backend | FastAPI, Python | API handling, authentication and orchestration |
| Computer Vision | OpenCV, NumPy | QR image decoding |
| Machine Learning | Scikit-learn, Joblib | Phishing classification |
| Cryptography | PyCryptodome, hashlib | URL encryption and fingerprinting |
| Database | SQLite, SQLAlchemy | User accounts and encrypted scan history |

### QR Scanning Pipeline

The scanning process consists of eight stages:

1. **Client Pre-Check:** Validates file extension, MIME type and size.
2. **HTTP Dispatch:** Sends the image to the backend through a REST API.
3. **Authentication:** Verifies JWT and identifies the authenticated user.
4. **Upload Validation:** Performs server-side file validation.
5. **QR Decoding:** OpenCV extracts the embedded URL.
6. **ML Classification:** Extracts 14 features and predicts phishing probability.
7. **Cryptographic Storage:** Generates SHA-256 fingerprints and encrypts URLs using AES-256-GCM.
8. **Safe UI Delivery:** Displays the URL and security analysis without activating the link.

## Machine Learning Model

**Algorithm:** Random Forest Classifier

| Parameter | Value |
|---|---|
| Dataset size | 6,000 URLs |
| Legitimate URLs | 3,000 |
| Phishing URLs | 3,000 |
| Features | 14 lexical features |
| Number of trees | 100 |
| Train-test strategy | GroupShuffleSplit |
| Domain leakage | Zero root-domain overlap |

### Feature Engineering

The model extracts 14 URL-based features, including:

- Domain length
- URL length
- Number of digits
- Number of slashes
- Number of hyphens
- Number of dots
- Subdomain count
- Number of query parameters
- HTTPS indicator
- Suspicious keywords
- URL shortening services
- IP-based URLs

### Model Evaluation

**In-Dataset Holdout Performance**

| Metric | Score |
|---|---:|
| Accuracy | 92.59% |
| Precision | 95.15% |
| Recall | 90.00% |
| F1-Score | 92.50% |

**External Real-World Evaluation**

| Metric | Score |
|---|---:|
| Accuracy | 70.00% |
| Precision | 62.50% |
| Recall | 100.00% |
| F1-Score | 76.92% |

The external evaluation revealed false positives on legitimate documentation URLs with deeply nested paths. This exposed a structural bias in the initial dataset and motivated the development of an improved candidate dataset collection pipeline.

*Note: The external evaluation used a benchmark of 20 URLs. These results should not be interpreted as production-level performance.*

## Security Implementation

| Security Mechanism | Implementation |
|---|---|
| Password Security | Argon2id |
| Authentication | JWT (HS256) |
| URL Encryption | AES-256-GCM |
| URL Fingerprinting | SHA-256 |
| Access Control | User-specific authorization |
| IDOR Prevention | Composite database queries |
| Upload Protection | 5 MB file-size restriction |
| Safe Rendering | Non-clickable URL display |

### CIA Triad Mapping

- **Confidentiality:** AES-256-GCM encryption and Argon2id password hashing.
- **Integrity:** GCM authentication tags, SHA-256 fingerprints and JWT signatures.
- **Availability:** Upload restrictions, in-memory decoding and defensive input validation.

## Technology Stack

**Frontend**
- React 18
- Vite
- Tailwind CSS
- React Router
- Lucide Icons

**Backend**
- Python
- FastAPI
- Uvicorn
- Pydantic

**Machine Learning and Computer Vision**
- Scikit-learn
- NumPy
- OpenCV
- Joblib
- tldextract

**Security and Database**
- PyCryptodome
- SHA-256
- SQLAlchemy
- SQLite
- Argon2id
- PyJWT

## Installation and Setup

### Prerequisites

- Python 3.10+
- Node.js and npm
- Git

### 1. Clone the Repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd QR-Shield
```

### 2. Backend Setup

```bash
cd backend

python -m venv venv
```

Activate the virtual environment.

**Windows**
```bash
venv\Scripts\activate
```

**Linux / macOS**
```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Configure environment variables using the provided `.env.example` file. Set a secure JWT secret and AES encryption key according to the project's configuration.

Start the backend:

```bash
uvicorn app.main:app --reload
```

Backend API: `http://127.0.0.1:8000`

API documentation: `http://127.0.0.1:8000/docs`

### 3. Frontend Setup

Open another terminal:

```bash
cd frontend

npm install
npm run dev
```

Open the local development URL displayed by Vite.

## Testing

QR Shield includes dedicated test suites for its major modules.

| Test Module | Tests | Status |
|---|---:|---|
| QR Decoding | 10/10 | Passed |
| ML Engine | 6/6 | Passed |
| Authentication and IAM | 10/10 | Passed |
| Cryptographic Vault | 10/10 | Passed |
| External Model Evaluation | 20 URLs | Audited |

Run the backend test suite:

```bash
pytest
```

## Future Improvements

- Expand the dataset with more diverse legitimate and phishing URLs.
- Improve generalization across unseen URL structures.
- Integrate continuously updated phishing threat intelligence.
- Explore advanced ML and deep learning classification approaches.
- Add additional security monitoring and audit capabilities.
- Improve deployment scalability and production readiness.

## Project Objective

QR Shield demonstrates how Machine Learning, Computer Vision, Applied Cryptography, and Information Security can work together to address QR-based phishing attacks.

The project focuses not only on detecting malicious URLs but also on ensuring that scanning, classification, authentication, and data storage follow a security-first architecture.

**Developed as an Information Security project integrating AI-driven threat detection, cryptographic protection, and secure software engineering.**
