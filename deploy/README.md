# Deployment Reference (`deploy/`)

## Service Ports

| Service | Host Port (Default) | Container Port | Notes |
| :--- | :---: | :---: | :--- |
| `frontend` | `3000` (`5173` in dev) | `8080` (`5173` in dev) | Unprivileged Nginx serving Vite build |
| `api` | `8000` | `8000` | FastAPI + Uvicorn (non-root `appuser`) |
| `postgres` | `5432` | `5432` | PostgreSQL 16 with named volume `pgdata` |
| `sensor` | — | — | Isolated Scapy process (`CAP_NET_RAW` only, `privileged: false`) |

## Environment Variables

All variables are documented in [`.env.example`](../.env.example). Never commit `.env` files to version control.
