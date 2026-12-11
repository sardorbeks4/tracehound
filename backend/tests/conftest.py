import os

os.environ.setdefault("TRACEHOUND_NO_APP", "1")
os.environ["TRACEHOUND_TRIAGE"] = "template"  # never call the real API from tests
