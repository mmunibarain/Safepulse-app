# SafePulse (PulseShield) — All-in-One App

Complete FastAPI backend, embedded UI/UX (all 9 screens), dual-mode database (SQLite locally + Upstash Redis on Vercel), and live emergency safety logics in one clean repository.

## Features Included
- **Hardened Auth & Anti-Spam**: 6-digit OTP verification on sign-up, fake/dummy number blocker (valid Pakistani prefixes, rejects `0000000`/`1234567`), weak PIN blocker, PBKDF2 password hashing, brute-force login lockout (5 attempts / 15 min), honeypot bot trap, and SMS/registration rate limits.
- **Dual-Mode Database**: Automatic local `safepulse.db` SQLite + Upstash Redis on Vercel.
- **Dual-Tone Siren Audio**: WebAudio API harmonic emergency wail + vibration pattern.
- **3x Shake-to-SOS**: Real `DeviceMotionEvent` acceleration delta detection (3 shakes within 2.6s).
- **Accident / Impact Detection**: G-force spike & speed-aware crash trigger → 15s countdown + siren.
- **Anti-Snatch Shield**: Sharp jerk + GPS speed spike detection (plus severe-jerk indoor fallback) → silent alert.
- **Fake Shutdown Decoy**: Realistic "Shutting down…" black screen with hidden 5-tap top-left corner + PIN unlock.
- **Built-in Test Lab**: Floating `Test Lab` button on Home, Shield, and Settings to test Siren, Shake, Accident, Snatch, and Fake Shutdown in one tap.

## Deploy to Vercel (New GitHub Repo)
1. Extract this zip into a folder.
2. Upload the extracted files (`main.py`, `requirements.txt`, `vercel.json`, `start.bat`, `.gitignore`, `README.md`) to a **new GitHub repository** (at the repo root).
3. In **Vercel → Add New Project**, import that GitHub repository and click **Deploy**.
4. *(Optional, for persistent cloud data & real SMS)* Add environment variables in Vercel Project Settings:
   - `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` (from Upstash Redis / Vercel Marketplace)
   - `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER`

## Run Locally (Windows)
```bat
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
start.bat
```
Open `http://127.0.0.1:8000` in your browser.

## Project Structure
- `main.py` — Complete FastAPI backend, embedded live UI/UX (all 9 screens), dual-mode DB, OTP auth, and safety logics.
- `ui/` — Standalone exported UI/UX source files (`code.html` for all 9 screens, `app.js`, `pulseshield_design_system.md`, and `pulseshield_logo.jpg`).
- `vercel.json` — Vercel Python deployment configuration routing all traffic to `main.py`.
- `requirements.txt` — Python dependencies (`fastapi`, `uvicorn[standard]`, `httpx`, `twilio`).
- `start.bat` — One-click Windows local runner.
