This Repository is based on Blue Team's MP2. 
The only files that are different are   
  
**Folders:**  
__pycache__  
.pytest_cache  
Task2_Exploit_Package  
  
**Files:**  
test_requirements.py  
Blue Team audited by WebBrosers.pdf (The actual Evaluation of the team)  

# Group-Project-2 - CSU Info

**Team:** Blue Team
**Members:**
- Emerson Tomlinson
- Maneeshka Thakur
- Eli Schneckloth
- Conor Lloyd-Wood

**Spec:** [docs/spec.pdf](docs/spec.pdf)

## Run (option 1: Python, nothing to install but Python 3.8+)
- Windows (PowerShell): `.\setup.ps1`
- Mac/Linux: `./setup.sh` (or `bash setup.sh`)

Open **http://localhost:8000**. To reset, stop the app and delete `app.db`.

## Run (option 2: Docker)
Requires Docker Desktop (Windows/Mac, incl. Apple Silicon) or Docker Engine (Linux).

    docker compose up --build

Open **http://localhost:8000**

Stop: `docker compose down`. Reset to a clean state (wipes DB and sessions): `docker compose down -v`

## Pre-seeded accounts
| Username | Password  | Role  |
|----------|-----------|-------|
| user1    | user1pass | user  |
| user2    | user2pass | user  |
| admin    | adminpass | admin |

## What's in the app
Users manage private notes. Standard users can only view, edit, or delete their own notes. Admin can see and delete all notes at `/admin`.

## Troubleshooting
- **Port 8000 in use:** stop whatever is using it, or change `8000:8000` in docker-compose.yml.
- **"Cannot connect to the Docker daemon":** start Docker Desktop first.
- **PowerShell blocks setup.ps1:** run `powershell -ExecutionPolicy Bypass -File setup.ps1`.
- **`./setup.sh` permission denied:** run `bash setup.sh` instead.
