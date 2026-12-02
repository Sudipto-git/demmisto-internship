# Terminal 1 — Start Flask API
/usr/local/bin/python3 /Volumes/X/coding/code/demmisto-internship/malicious-scanner-project/app.py

# Terminal 2 — Start Dashboard
cd /Volumes/X/coding/code/demmisto-internship/malicious-scanner-project
python3 -m http.server 8080

# Terminal 3 — Start n8n (on Ubuntu laptop)
docker start n8n

open http://localhost:8080/dashboard.html
http://localhost:8080/dashboard.html

The Project has been deployed on render.
link for access: https://demmisto-internship.onrender.com

Thus i had to open my another laptop all the time because of n8n I just changed the hosting from n8n to render thus it can work whenever I need.

AI Assistance: AI-based tools were used as supplementary coding assistance during development and debugging. The project implementation, integration, testing, and evaluation were reviewed and validated by me.
