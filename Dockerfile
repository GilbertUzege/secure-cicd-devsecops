# Minimal, current base image pinned by digest (tag kept for readability)
FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f

# Apply Debian security updates released after the base image was built
RUN apt-get update \
 && apt-get upgrade -y \
 && rm -rf /var/lib/apt/lists/*

# No .pyc files, unbuffered logs, no pip cache in the image
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Dedicated unprivileged user with no login shell
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app

WORKDIR /app

# Dependencies first (cached layer), then only the application code
COPY app/requirements.txt .
RUN pip install -r requirements.txt
COPY app/ .

# Drop root before the app starts
USER 10001:10001

EXPOSE 8000

# Lets Docker / orchestrators detect a hung app (slim has no curl, so use Python)
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]

# Production server instead of Flask's debug server
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "app:app"]