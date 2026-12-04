# sqlmap for tests/sqlmap/run.sh. Runs only on the internal network.
FROM python:3.12-slim
RUN pip install --no-cache-dir sqlmap
USER nobody
WORKDIR /tmp
ENTRYPOINT ["sqlmap"]
