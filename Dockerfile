FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
COPY rules/ ./rules/
RUN pip install --no-cache-dir .
EXPOSE 4318
ENV ATALAIA_DB=/data/atalaia.db
ENV ATALAIA_RULES=/app/rules/default.yaml
VOLUME ["/data"]
CMD ["atalaia", "run", "--host", "0.0.0.0", "--port", "4318"]
