# ML-WAF Test Bench

A secure web application for testing machine-learning web application firewalls
against SQL injection. Built module by module from `MLWAF-TestBench-Build-Guide.md`.

## Setup

1. Create a virtual environment and install dependencies:

   ```bash
   python -m venv venv
   source venv/bin/activate        # Windows: venv\Scripts\activate
   pip install -r requirements.txt