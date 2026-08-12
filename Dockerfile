FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir poetry==1.8.4

COPY pyproject.toml README.md ./
COPY authbypass ./authbypass

RUN poetry config virtualenvs.create false \
    && poetry install --only main --no-interaction --no-ansi

ENTRYPOINT ["authbypass"]
CMD ["--help"]
