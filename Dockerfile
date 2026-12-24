FROM python:3.10-slim
WORKDIR /app
COPY serve/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY model_utils.py .
COPY serve/app.py serve/technique_map.json ./serve/
COPY results/champion ./results/champion
RUN useradd --create-home appuser
USER appuser
EXPOSE 8000
CMD ["uvicorn", "serve.app:app", "--host", "0.0.0.0", "--port", "8000", "--app-dir", "/app", "--no-access-log"]
