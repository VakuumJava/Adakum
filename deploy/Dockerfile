# adkit: панель команды Attack-Defense. Только stdlib.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --uid 10001 --create-home adkit
WORKDIR /app
COPY adkit /app/adkit
COPY README.md /app/adkit/server/static/help.md
RUN mkdir -p /data && chown adkit:adkit /data
USER adkit
VOLUME ["/data"]
EXPOSE 8080
CMD ["python3", "-m", "adkit.server", "--data", "/data", "--host", "0.0.0.0", "--port", "8080", "--trust-proxy", "--secure-cookies"]
