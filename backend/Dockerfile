FROM python:3.12-slim

WORKDIR /app

ARG SYSTEM=loc
ARG BACKEND_BASE_PATH=/api

ENV SYSTEM=${SYSTEM}
ENV BACKEND_BASE_PATH=${BACKEND_BASE_PATH}

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "80"]
