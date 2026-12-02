FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/firehothram
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --no-create-home fh && install -d -o fh -g fh /var/lib/firehothram
COPY app.py store.py identity.py settings.py run_local.py manage.py recovery.py setup_local.py decoy.py ./
COPY static ./static
COPY templates ./templates
USER 10001:10001
CMD ["python","run_local.py","--container"]
