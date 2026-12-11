FROM python:3.13-slim
WORKDIR /app
RUN useradd --create-home --uid 10001 tracehound
COPY pyproject.toml ./
COPY tracehound ./tracehound
RUN pip install --no-cache-dir . && mkdir /data && chown tracehound /data
USER tracehound
ENV TRACEHOUND_DB=/data/tracehound.db
EXPOSE 8000
CMD ["uvicorn", "tracehound.api:app", "--host", "0.0.0.0", "--port", "8000"]
