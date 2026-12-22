FROM python:3.12.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY incident_kit/ incident_kit/
USER 65532:65532
ENTRYPOINT ["python", "-m", "incident_kit"]
