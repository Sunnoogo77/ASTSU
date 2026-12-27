FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY astsu.py .
COPY modules ./modules
RUN chmod +x astsu.py && ln -s /app/astsu.py /usr/local/bin/astsu

ENTRYPOINT ["astsu"]
