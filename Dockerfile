FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    "fastapi[standard-no-cloud]>=0.136.1" \
    "uvicorn[standard]>=0.34.0" \
    "python-multipart>=0.0.20" \
    "asyncpg>=0.30.0" \
    "httpx>=0.28.0" \
    "python-jose[cryptography]>=3.3.0"

COPY . .

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
