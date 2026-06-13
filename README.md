# FastAPI Authentication Microservice

A production-ready Authentication and Authorization Microservice built with **FastAPI** and **SQLAlchemy**. It supports JWT authentication, refresh token rotation, OAuth2 social login (Google & GitHub), Role-Based Access Control (RBAC), secure session management, and database-audited logs.

---

## Features

- **JWT Authentication**: Full authentication flow using Access and Refresh tokens.
- **Refresh Token Rotation**: Enhanced security with token reuse detection and revokable sessions.
- **OAuth2 Social Sign-In**: Integrated flows for Google and GitHub.
- **Role-Based Access Control (RBAC)**: Fine-grained, resource/action-based permissions.
- **Session Management**: Lists active user sessions and allows remote revocation of sessions.
- **Audit Logging**: Automatic tracking of important events (logins, password resets, role changes).
- **Asynchronous DB Engine**: Built on SQLAlchemy 2.0 with full async support (SQLite locally, PostgreSQL in production).

---

## Repository Structure

```text
auth-service/
├── app/
│   ├── api/
│   │   ├── v1/
│   │   │   ├── routes/
│   │   │   │   ├── auth.py        # Login, register, logout, refresh, reset
│   │   │   │   ├── oauth.py       # Google, GitHub OAuth2 login/callback
│   │   │   │   ├── users.py       # Admin CRUD & role assignment
│   │   │   │   └── sessions.py    # List and revoke user sessions
│   │   │   └── router.py
│   │   └── deps.py                # FastAPI dependencies (RBAC, Current User)
│   ├── core/
│   │   ├── config.py              # Pydantic Settings
│   │   ├── security.py            # Token generation & hashing
│   │   └── exceptions.py          # Custom HTTP exceptions
│   ├── db/
│   │   ├── session.py             # Database session setup
│   │   └── migrations/            # Alembic schema migrations
│   ├── models/
│   │   ├── user.py
│   │   ├── role.py
│   │   ├── session.py
│   │   └── audit_log.py
│   └── main.py                    # App entrypoint and startup seeding
├── tests/                         # Full Pytest suite
├── requirements.txt               # Dependencies
├── pytest.ini                     # Pytest configuration
├── Dockerfile                     # Multi-stage production build
└── docker-compose.yml             # Production composition (PostgreSQL, Redis, App)
```

---

## Local Setup

### 1. Prerequisites
- Python 3.12+
- Redis (optional locally, required for OAuth state tracking)

### 2. Environment Configuration
Create a `.env` file in the root directory:
```env
DATABASE_URL=sqlite+aiosqlite:///./auth_dev.db
REDIS_URL=redis://localhost:6379
SECRET_KEY=your-super-secret-key-change-in-production
ACCESS_TOKEN_EXPIRE_MINUTES=15
REFRESH_TOKEN_EXPIRE_DAYS=30

# OAuth Credentials
GOOGLE_CLIENT_ID=your-google-id
GOOGLE_CLIENT_SECRET=your-google-secret
GITHUB_CLIENT_ID=your-github-id
GITHUB_CLIENT_SECRET=your-github-secret

FRONTEND_URL=http://localhost:3000
ENVIRONMENT=development
```

### 3. Install Dependencies
```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### 4. Run Migrations
```bash
alembic upgrade head
```

### 5. Start the Server
```bash
uvicorn app.main:app --reload
```
Navigate to `http://127.0.0.1:8000/docs` to view the interactive API documentation.

---

## Running Tests
Run the test suite with `pytest`:
```bash
pytest tests/ -v
```

---

## Production Deployment (Docker)
To build and spin up the complete service stack (Postgres, Redis, and FastAPI App):
```bash
docker-compose up --build
```
