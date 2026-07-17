FROM python:3.8-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/bundle

WORKDIR /service

COPY pipeline_bundles/pa_srank/1.0.0/requirements.autodl-reference.txt /tmp/requirements-science.txt
COPY pasrank_runtime/requirements-service.txt /tmp/requirements-service.txt
RUN pip install --no-cache-dir -r /tmp/requirements-science.txt -r /tmp/requirements-service.txt

COPY pipeline_bundles/pa_srank/1.0.0 /bundle
RUN chmod -R a-w /bundle
COPY pasrank_runtime/app.py pasrank_runtime/schemas.py ./
COPY pasrank_runtime/tests ./tests

EXPOSE 8090
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8090", "--no-access-log"]
