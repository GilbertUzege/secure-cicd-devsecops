# FLAW: full, end-of-life base image with hundreds of OS-level CVEs
FROM python:3.8

# FLAW: secret baked into an image layer
ENV API_TOKEN=dnt_test_7Rq2Lx9VbK4mZp8Wc1Ty6Hs3Nf5Gd0Ja

# FLAW: ADD instead of COPY, and the whole build context is copied in
ADD . /app
WORKDIR /app/app

RUN pip install -r requirements.txt

EXPOSE 5000
# FLAW: no USER instruction -> container runs as root
# FLAW: no HEALTHCHECK
CMD ["python", "app.py"]
