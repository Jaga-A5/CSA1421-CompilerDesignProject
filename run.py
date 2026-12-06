"""
Startup script for VulnX 2.0 Web Application.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from backend.app import create_app
from backend.app.extensions import db

app = create_app()

with app.app_context():
    db.create_all()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"Starting VulnX 2.0 on http://localhost:{port}")
    app.run(debug=False, host="0.0.0.0", port=port)
