# The strict reader. The same image also runs the tester (editor, dispatcher, comparator, minimiser).
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY requirements.txt /tmp/requirements.txt
# extra_ca is only for computers whose antivirus or company proxy signs web traffic again. Without it nothing changes.
RUN --mount=type=secret,id=extra_ca,required=false \
    cat /etc/ssl/certs/ca-certificates.crt $(ls /run/secrets/extra_ca 2>/dev/null) > /tmp/ca.pem \
 && pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore --cert /tmp/ca.pem --only-binary=:all: --require-hashes -r /tmp/requirements.txt \
 && rm /tmp/ca.pem /tmp/requirements.txt
COPY strict.py /app/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
USER nobody
EXPOSE 7000
CMD ["python", "/app/strict.py"]
