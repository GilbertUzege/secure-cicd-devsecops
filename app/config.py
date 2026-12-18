"""Configuration is read from the environment at start-up - never from source code."""
import os

# Fail closed: if a secret is missing, the app refuses to start instead of
# silently running with a weak default.
SECRET_KEY = os.environ["SECRET_KEY"]
API_TOKEN = os.environ["API_TOKEN"]