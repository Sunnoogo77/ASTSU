# Cache Redis de l'API.
FROM redis:7-alpine
RUN apk upgrade --no-cache
COPY demarrer.sh /demarrer.sh
USER redis
EXPOSE 6379
CMD ["sh", "/demarrer.sh"]
