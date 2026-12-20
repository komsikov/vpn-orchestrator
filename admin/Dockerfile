FROM python:3.13-slim-bookworm
WORKDIR /opt/vpn-admin
COPY requirements.txt worker-requirements.txt ./
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt \
    && groupadd --gid 10001 vpn-admin \
    && useradd --uid 10001 --gid vpn-admin --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin vpn-admin
COPY settings.py web.py set_password.py ./
COPY static/ ./static/
ENV VPN_ADMIN_SOCKET=/run/vpn-admin/worker.sock VPN_ADMIN_AUTH=/var/lib/vpn-admin/auth.json
USER vpn-admin
ENTRYPOINT ["python3", "-EsB", "/opt/vpn-admin/web.py"]
