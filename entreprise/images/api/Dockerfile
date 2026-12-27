# API de la boutique : elle interroge la base de données et le cache.
FROM python:3.12-alpine
RUN apk upgrade --no-cache
RUN pip install --no-cache-dir PyMySQL==1.1.2 redis==6.4.0
COPY api.py /app/api.py
USER nobody
EXPOSE 8000
CMD ["python", "-u", "/app/api.py"]
