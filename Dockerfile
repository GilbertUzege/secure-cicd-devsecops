# FLAW: full, end-of-life base image with hundreds of OS-level CVEs
FROM python:3.8

# FLAW: ADD instead of COPY, and the whole build context is copied in
ADD . /app
WORKDIR /app/app

RUN pip install -r requirements.txt

EXPOSE 5000
# FLAW: no USER instruction -> container runs as root
# FLAW: no HEALTHCHECK
CMD ["python", "app.py"]