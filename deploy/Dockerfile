# Multi-stage single-player Wavelength + Radial Atlas image.
# Stage 1 bundles the Radial Atlas frontend against pinned kvnloo/radial-atlas.
FROM node:22-slim AS atlas-builder
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates patch \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build/atlas
COPY atlas/package.json atlas/index.html atlas/adapter.js atlas/live.js atlas/engine.patch ./
RUN npm install --no-audit --no-fund && npm run build && patch -s -p1 -d dist/engine < engine.patch

# Stage 2 installs Wavelength (stdlib-only Python) and mounts the bundled Atlas.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WAVELENGTH_DATA_DIR=/var/lib/wavelength

RUN useradd --create-home --shell /bin/sh wavelength \
    && mkdir -p /var/lib/wavelength /opt/wavelength \
    && chown -R wavelength:wavelength /var/lib/wavelength /opt/wavelength

WORKDIR /opt/wavelength
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .

COPY --from=atlas-builder /build/atlas/dist /opt/wavelength/atlas
RUN chown -R wavelength:wavelength /opt/wavelength/atlas

USER wavelength
VOLUME ["/var/lib/wavelength"]
EXPOSE 7742

# Initializes a database on first run (set WAVELENGTH_DEMO=1 for synthetic demo data)
# and serves the localhost-only HTTP API + Radial Atlas frontend.
ENTRYPOINT ["/bin/sh", "-c", "if [ ! -f \"$WAVELENGTH_DATA_DIR/wavelength.db\" ]; then if [ \"${WAVELENGTH_DEMO:-0}\" = \"1\" ]; then wavelength init --demo; else wavelength init; fi; fi && exec wavelength serve --port \"${WAVELENGTH_PORT:-7742}\" --atlas-dir /opt/wavelength/atlas"]
