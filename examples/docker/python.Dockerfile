# Example Python app image with southpaw as an entrypoint gate.

ARG SOUTHPAW_IMAGE=southpaw:local
FROM ${SOUTHPAW_IMAGE} AS gate
FROM python:3.12-slim AS runtime

WORKDIR /app

# Install your app dependencies / copy app code as usual
# COPY requirements.txt .
# RUN pip install --no-cache-dir -r requirements.txt
# COPY . .

COPY --from=gate /usr/local/bin/southpaw /usr/local/bin/southpaw

COPY examples/policies/python-runtime.yaml /etc/southpaw/southpaw.yaml
USER 10001:10001

# Run Southpaw first, then replace PID 1 with the Python process (`--exec` uses exec on Unix).
ENTRYPOINT ["/usr/local/bin/southpaw", "check", "--policy", "/etc/southpaw/southpaw.yaml", "--exec", "python", "-m", "your_app"]
