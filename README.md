# AI Spam and Phishing Detection

Project workspace for developing and serving spam and phishing detection models.

## Run the full-stack application

### Backend

From the project root:

```powershell
cd backend
..\.venv\Scripts\python.exe -m pip install -r requirements.txt
..\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

Run the notebook's final training cell first; the backend requires
`models/sms_spam_pipeline.joblib`.

API documentation is available at:

- http://localhost:8000/docs
- http://localhost:8000/redoc

### Frontend

From the project root:

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173.

## Production configuration

Copy `backend/.env.example` to `backend/.env` and replace every placeholder:

- `SPAM_GUARD_SECRET`: at least 32 random characters, used for JWT/OAuth state signing.
- `SPAM_GUARD_TOKEN_KEY`: valid Fernet key for encrypted email OAuth tokens.
- `SPAM_GUARD_DATABASE_URL`: production database URL.
- `SPAM_GUARD_ALLOWED_ORIGINS`: exact comma-separated frontend origins.
- `SPAM_GUARD_FRONTEND_URL`: public frontend URL used after OAuth callbacks.
- `SPAM_GUARD_ENV=production`: enables production API behavior and HSTS.
- OAuth provider credentials are required only when email integrations are enabled.

Generate a Fernet key with:

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

The backend rejects startup when required security settings are missing or too weak.
Do not commit `.env` files or production secrets.

## Deployment

1. Build and test the frontend: `cd frontend; npm ci; npm run build`.
2. Install pinned backend dependencies: `python -m pip install -r backend/requirements.txt`.
3. Set production environment variables and provision persistent database storage.
4. Run the backend with TLS termination in front of Uvicorn.
5. Serve `frontend/dist` as static files through HTTPS.
6. Verify `GET /health` and confirm `database=ok` and `model=ok`.
7. Configure backups for the production database and rotate secrets if exposed.

The current model is an SMS-trained binary ham/spam baseline. Phishing
classification is rule-assisted and is not claimed to be a verified
three-class ML prediction.
