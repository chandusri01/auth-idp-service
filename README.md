# Custom Auth & Identity Provider (IdP) Microservice

A lightweight authentication and identity provider service built with **FastAPI**, **SQLite**, and **JWT**.

## Features
- User Signup & Login (bcrypt password hashing)
- Access Token & Refresh Token issuance
- **Refresh Token Rotation** with reuse detection (revokes all sessions if a revoked token is reused)
- Protected route verification (`/auth/me`)
- Logout from all active devices (`/auth/logout-all`)

## Run Locally
```bash
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --reload
