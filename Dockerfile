# ==============================================================================
# TUM-OpenSIEM Open-Source SIEM Appliance Dockerfile (GNU AGPLv3)
# Multi-stage Turnkey Container Build:
#   Stage 1: Web HUD Build (Node.js 22 Alpine)
#   Stage 2: .NET 8.0 SDK Publish (Tum.Siem.Server with Web HUD and Sigma Rules)
#   Stage 3: Hardened Enterprise Runtime Image (.NET 8.0 ASP.NET Debian Bookworm Slim)
# ==============================================================================

# STAGE 1: Web HUD Production Bundle
FROM node:22-alpine AS web-builder
WORKDIR /web
ENV ELECTRON_SKIP_BINARY_DOWNLOAD=1

# Cache package manifests
COPY Tum.Siem.Web/package*.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund

# Copy web source and compile into static assets
COPY Tum.Siem.Web/ ./
RUN npm run build

# STAGE 2: .NET 8.0 SDK Publish (Debian glibc for native DuckDB + Npgsql compatibility)
FROM mcr.microsoft.com/dotnet/sdk:8.0-bookworm-slim AS dotnet-builder
ARG SIEM_RELEASE_VERSION=2.1.0
WORKDIR /src

# Copy solution and project files for layer caching
COPY global.json Directory.Build.props Tum.Socs.sln ./
COPY Tum.Log/Tum.Log.csproj ./Tum.Log/
COPY Tum.Siem.Domain/Tum.Siem.Domain.csproj ./Tum.Siem.Domain/
COPY Tum.Siem.Application/Tum.Siem.Application.csproj ./Tum.Siem.Application/
COPY Tum.Siem.Infrastructure/Tum.Siem.Infrastructure.csproj ./Tum.Siem.Infrastructure/
COPY Tum.Siem.Agent/Tum.Siem.Agent.csproj ./Tum.Siem.Agent/
COPY Tum.Siem.Server/Tum.Siem.Server.csproj ./Tum.Siem.Server/
COPY tests/Tum.Log.Tests/Tum.Log.Tests.csproj ./tests/Tum.Log.Tests/

RUN dotnet restore Tum.Siem.Server/Tum.Siem.Server.csproj

# Copy C# sources and rules
COPY Tum.Log/ ./Tum.Log/
COPY Tum.Siem.Domain/ ./Tum.Siem.Domain/
COPY Tum.Siem.Application/ ./Tum.Siem.Application/
COPY Tum.Siem.Infrastructure/ ./Tum.Siem.Infrastructure/
COPY Tum.Siem.Server/ ./Tum.Siem.Server/
COPY rules/ ./rules/
COPY decoder-packs/ ./decoder-packs/

# Copy compiled Web HUD from Stage 1 into Tum.Siem.Server/wwwroot
COPY --from=web-builder /Tum.Siem.Server/wwwroot ./Tum.Siem.Server/wwwroot

# Publish Release
RUN dotnet publish Tum.Siem.Server/Tum.Siem.Server.csproj \
    -c Release \
    -o /app/publish \
    "/p:SiemReleaseVersion=${SIEM_RELEASE_VERSION}" \
    /p:UseAppHost=false

# STAGE 3: Minimal Hardened Runtime (glibc Debian bookworm-slim for native DuckDB bindings)
FROM mcr.microsoft.com/dotnet/aspnet:8.0-bookworm-slim AS final
WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl wget ca-certificates tzdata && \
    rm -rf /var/lib/apt/lists/*

# Create deterministic non-root user (UID/GID 1000 matches Helm securityContext).
# Upgrading from an image that used an auto-allocated UID: existing ledger volumes are re-owned by the compose
# ledger-permissions step (Helm: fsGroup 1000). Elsewhere: chown -R 1000:1000 the volume once before starting.
RUN groupadd -r -g 1000 tumsiem && useradd -r -u 1000 -g 1000 -d /app -s /sbin/nologin tumsiem && \
    mkdir -p /app/tum_logs /app/rules /app/decoder-packs /app/certs && \
    chown -R tumsiem:tumsiem /app

COPY --from=dotnet-builder --chown=tumsiem:tumsiem /app/publish .
COPY --chown=tumsiem:tumsiem rules ./rules
COPY --chown=tumsiem:tumsiem decoder-packs ./decoder-packs

USER tumsiem

# Non-root container binds unprivileged Syslog port 5514 (map host/Service 514 -> 5514)
EXPOSE 5200 5514/udp 5514/tcp
ENV ASPNETCORE_URLS=http://+:5200
ENV ASPNETCORE_ENVIRONMENT=Production
ENV Siem__Syslog__UdpPort=5514
ENV Siem__Syslog__TcpPort=5514
ENV DOTNET_EnableDiagnostics=0
ENV TZ=Asia/Bangkok

HEALTHCHECK --interval=15s --timeout=4s --retries=3 --start-period=10s \
  CMD sh -c 'if [ -f /app/certs/root-ca.pem ]; then curl -fsS --cacert /app/certs/root-ca.pem https://localhost:5200/health >/dev/null; else curl -fsS http://localhost:5200/health >/dev/null; fi' || exit 1

ENTRYPOINT ["dotnet", "Tum.Siem.Server.dll"]
