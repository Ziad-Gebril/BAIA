FROM python:3.12-slim

WORKDIR /app
COPY capture_tap.py /app/capture_tap.py

USER 65534:65534
ENTRYPOINT ["python", "/app/capture_tap.py"]
