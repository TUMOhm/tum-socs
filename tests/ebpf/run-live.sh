#!/bin/sh
# Runs KernelProbeTests with live kernel probes. Usage (privileged container, repo mounted read-only at /src):
#   docker run --rm --privileged --user root --pid=host -v /sys:/sys -v "$PWD:/src:ro" tum-ebpf-test sh /src/tests/ebpf/run-live.sh [filter]
mountpoint -q /sys/kernel/tracing || mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
cp -r /src /w && cd /w && find . \( -name bin -o -name obj \) -prune -exec rm -rf {} +
TUM_TEST_EBPF=1 dotnet test tests/Tum.Log.Tests -p:LangVersion=12 --filter "FullyQualifiedName~${1:-KernelProbeTests}" --logger "console;verbosity=detailed"
