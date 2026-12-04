# Vulnerable test app (tests/sqlmap/app.py). TEST ONLY: run it on the
# internal network of tests/sqlmap/run.sh, never with a published port.
FROM python:3.12-slim
RUN pip install --no-cache-dir pymysql==1.1.1 cryptography
COPY app.py /app/app.py
USER nobody
CMD ["python", "-u", "/app/app.py"]
