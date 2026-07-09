#!/usr/bin/env python3
"""Initialize the DNS Web Manager database."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app import app, db, seed_admin

with app.app_context():
    db.create_all()
    seed_admin()
    print("Database initialized successfully")
