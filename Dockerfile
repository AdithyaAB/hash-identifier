FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE hash_identifier.py ./
RUN pip install --no-cache-dir .
USER nobody
ENTRYPOINT ["hashid"]
