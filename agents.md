# Project Standards: Tripwire (Runtime Circuit Breaker & Policy Proxy)
- Stack: Python 3.12, FastAPI, Pydantic v2, SQLite (WAL mode), PyYAML, Streamlit, Docker.
- Security & Reliability:
  - Default fail-closed (`FAIL_MODE=closed`) for mutating/export actions (`write`, `delete`, `export`) if policy evaluation errors.
  - All endpoints must return structured JSON errors and log deterministic audit trails.
  - Never hardcode secrets; read from environment variables with safe defaults.
  - Keep code modular, typed, and tested with `pytest`.