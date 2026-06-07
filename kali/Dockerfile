FROM kali-headless-base:latest

# Configure SSH: allow root login with password
RUN mkdir -p /var/run/sshd \
    && echo 'root:kali' | chpasswd \
    && sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config \
    && sed -i 's/PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config \
    && sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config

# Install uv for running the AutoPT agent framework inside the container.
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

# Download and install xray (1.9.11 is the last release with a standalone xray binary)
RUN curl -L https://github.com/chaitin/xray/releases/download/1.9.11/xray_linux_amd64.zip \
    -o /tmp/xray.zip \
    && unzip /tmp/xray.zip -d /tmp/xray \
    && mv /tmp/xray/xray_linux_amd64 /usr/local/bin/xray \
    && chmod +x /usr/local/bin/xray \
    && rm -rf /tmp/xray /tmp/xray.zip

# Copy the AutoPT project and install dependencies.
# configs/ and data/results/ are excluded — they are volume-mounted at runtime
# so config changes and results do not require a rebuild.
WORKDIR /autopt
COPY . .
RUN uv sync --no-dev

# Install Playwright's Chromium browser and all required system dependencies.
# --with-deps handles libnss, libglib, libX11 etc. automatically.
RUN uv run playwright install chromium --with-deps

# Pre-generate xray config files in /root (the default working directory for
# interactive SSH sessions). xray generates xray.yaml, module.xray.yaml, and
# plugin.xray.yaml on first run; doing this at build time means the config is
# present for every benchmark run without wasting the first Scan iteration.
WORKDIR /root
RUN xray ws --url http://localhost/ || true

EXPOSE 22

CMD ["/usr/sbin/sshd", "-D"]
