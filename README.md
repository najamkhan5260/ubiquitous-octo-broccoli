# CyberShield AI

AI-Powered Windows Security Operations Center

Local Flask-based dashboard for monitoring Windows failed logins (Event ID 4625), detecting suspicious login patterns, assigning risk scores, storing alerts in SQLite, and experimental Extra Trees classification.

## Features
- Windows Security Event monitoring
- Suspicious login detection
- Risk scoring and severity classification
- SQLite persistent storage
- Security analytics dashboard
- Experimental machine learning

## Technology
Python, Flask, SQLite, Pandas, NumPy, Scikit-learn, HTML, CSS and JavaScript.

## Installation
Run PowerShell as Administrator, navigate to the project folder, then run:

    & ".\.venv\Scripts\python.exe" -m pip install -r requirements.txt

## Start

    & ".\.venv\Scripts\python.exe" -u .\app.py

Open http://127.0.0.1:5000

## Disclaimer
Educational and defensive monitoring project. ML predictions are experimental, not confirmed threat verdicts.
