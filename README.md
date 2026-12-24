# Cryptography — AES-256-GCM File Encryption Vault

Flask-based web vault for authenticated file encryption and decryption using **AES-256-GCM**, **PBKDF2HMAC** key derivation, `.enc` streaming, and **SQLite** audit logging.

## Key Features
- Authenticated encryption and decryption with AES-256-GCM
- Passphrase-based key derivation using PBKDF2HMAC
- Streaming `.enc` file handling
- Audit log history stored in SQLite (`instance/app.db`, excluded via `.gitignore`)

## Project Structure
- `app.py` — Flask routes and application entry point
- `crypto_engine.py` — AES-256-GCM and PBKDF2HMAC operations
- `models.py` — SQLAlchemy / SQLite audit models
- `requirements.txt` — Python dependencies
- `templates/` — `base.html`, `index.html`, `history.html`

## Setup & Run
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```
## Author
Shubham Prakash (`@shubham-cyber-lab`)
