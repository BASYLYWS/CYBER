
from datetime import datetime

def log_event(message):
    with open("production.log", "a") as f:
        f.write(f"{datetime.now()} - {message}\n")
