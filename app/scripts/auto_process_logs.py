import time
import os
import subprocess

while True:
    print("Processing logs...")
    subprocess.run(["python", "process_logs.py"], cwd=os.path.dirname(__file__))
    time.sleep(5)  # every 5 seconds
