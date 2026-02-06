Analysis Engine – Member 1

This folder contains the analysis and risk scoring scripts developed by
Member 1 for the graduation project.

Files:
- n1_dns_network.py : Domain and DNS analysis
- n2_geolocation.py : IP and hosting information
- n3_blacklist_checker.py : Blacklist and reputation checks
- n4_Risk_Scoring.py : Final risk scoring module

How to run:
python n4_Risk_Scoring.py

Input:
- URL (string)

Output:
- JSON result containing:
  - risk_score
  - risk_level

Dependencies:
- Python 3.9+
- requests
- dnspython
- python-whois
- tldextract
- python-dateutil
- python-dotenv

Configuration:
- API keys were created and tested locally by Member 1 during development.
- A .env.example file is provided to document the required environment
  variables for backend integration.
- The actual .env file containing API keys is not included.

Notes:
- API keys are not hardcoded in the source code.
- Configuration is handled via environment variables.
