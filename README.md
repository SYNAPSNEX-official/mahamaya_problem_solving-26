# Cyberspace

**A platform designed to help identify and analyse cyberbullying and online scams.**

## About the Project

We came up with the idea for Cyberspace to address the problem of cyberbullying and online scams.

After developing the concept, we explained our idea and requirements to AI, including what we wanted the system to do on both the backend and frontend. We used AI as a development tool to help turn our idea into a working proof of concept.

The concept, intended functionality, and project direction were decided by us.

## Main Features

- **Cyberbullying Detection** – Identifies potentially harmful messages and repeated targeting patterns.
- **Scam Detection** – Identifies suspicious messages, links, and common scam patterns.
- **Behaviour Analysis** – Examines interactions between accounts and identifies repeated behaviour.
- **Timeline Analysis** – Displays activity patterns over time.
- **Network Analysis** – Visualises interactions between accounts and targets.
- **Evidence Reports** – Provides explanations and supporting events for identified patterns.
- **Dataset Upload** – Allows users to upload CSV files for analysis.

## Technology
```
 .
├──  backend
│   ├──  __init__.py
│   ├──  api
│   │   ├──  __init__.py
│   │   └──  routes.py
│   ├──  core
│   │   ├──  __init__.py
│   │   ├──  analysis.py
│   │   ├──  datasets.py
│   │   ├──  errors.py
│   │   ├──  indicators.py
│   │   ├──  report.py
│   │   └──  scoring.py
│   ├──  requirements.txt
│   ├──  run.py
│   ├──  store.py
│   └──  tests
│       ├──  __init__.py
│       ├──  test_api.py
│       └──  test_core.py
├──  docs
│   ├──  API.md
│   ├──  FRONTEND_GUIDE.md
│   └──  sample_events.csv
├──  public
│   └──  index.html
├──  Public
│   ├──  app.js
│   ├──  dashboard.css
│   ├──  index.html
│   └──  styles.css
└── 󰂺 README.md
```
**Backend**
- Python
- Flask
- Pandas
- NumPy
- NetworkX

**Frontend**
- HTML
- CSS
- JavaScript

## Running the Backend

Requirements: Python 3.10+

Install dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
```

Start the server:

```bash
python -m backend.run
```

The API will be available at:

`http://127.0.0.1:5000/api`

## Project Status

Cyberspace is currently a proof of concept. It uses rule-based indicators and behavioural analysis to identify potentially harmful activity.

Its results are intended to assist human review, not make final decisions about users or accounts.

## AI Usage

AI was used as a development assistant for implementing both the backend and frontend.

We provided the project idea, requirements, expected functionality, and instructions for how the different parts should work. AI assisted in translating those requirements into code.

The project was developed through our direction, decisions, and evaluation of the resulting implementation.