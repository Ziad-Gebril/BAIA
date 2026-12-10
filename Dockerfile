FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml ./
COPY app ./app
COPY migrations ./migrations
RUN pip install --no-cache-dir .

EXPOSE 8000

# Keep request.client as the direct socket peer. Forwarded headers are parsed
# only by the application when that peer matches TRUSTED_PROXY_CIDRS.
CMD ["uvicorn", "leadflow.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
