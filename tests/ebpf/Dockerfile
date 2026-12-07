# Live kernel eBPF test image: .NET 8 SDK + bpftrace 0.20 (Ubuntu 24.04). See docs/development/TESTING.md.
FROM mcr.microsoft.com/dotnet/sdk:8.0-noble
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends bpftrace >/dev/null && rm -rf /var/lib/apt/lists/*
# One-shot test runner, not a service. Non-root by default; the live run opts into root (--user root) to load eBPF.
HEALTHCHECK NONE
USER ubuntu
