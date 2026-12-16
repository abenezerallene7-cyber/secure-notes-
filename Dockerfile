FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# Run as non-root; /data holds the SQLite file
RUN useradd -m app && mkdir /data && chown app /data
USER app
ENV DATABASE_PATH=/data/notes.db
EXPOSE 8000
# Single worker + threads: the login rate limiter is stored in SQLite, so it is shared anyway
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "2", "--threads", "4", "wsgi:app"]
