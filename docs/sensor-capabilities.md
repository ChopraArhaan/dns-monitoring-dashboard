# Sensor Privileges, Capabilities, and Platform Constraints

## 1. Docker Desktop (Windows / macOS) Live Capture Constraint

Docker Desktop runs containers inside a lightweight Linux VM. As a result, a container **cannot** directly sniff DNS traffic on the Windows/macOS host network interface.

- **Default dev/test path:** Use **PCAP replay** (`sensor replay --pcap ...`) or the **synthetic traffic generator** (`sensor simulate --profile demo`). Both work identically on Windows, macOS, and Linux without raw sockets.
- **Live capture (`sensor live`):** Supported as a **Linux-first** deployment using `network_mode: host` or a dedicated/SPAN mirror interface attached to the container.

## 2. `CAP_NET_RAW` and Non-Root Execution in Docker

### The Problem
In Linux containers, `cap_add: [NET_RAW]` grants `NET_RAW` to the container's **permitted/bounding** set, **not** the **ambient** set for a non-root `USER`. Consequently, a non-root Python process inside Docker fails with `PermissionError: [Errno 1] Operation not permitted` when opening an `AF_PACKET` raw socket unless capabilities are explicitly configured.

### Our Choice & Security Trade-Off
In `sensor/Dockerfile`, we:
1. Install `libcap2-bin`.
2. Grant `cap_net_raw+ep` on the resolved `python3` binary (`setcap cap_net_raw+ep "$(readlink -f "$(which python3)")"`).
3. Run the container as non-root `USER sensoruser`.
4. In `docker-compose.yml`, pair this with `privileged: false`, `cap_drop: [ALL]`, `cap_add: [NET_RAW]`, and `security_opt: [no-new-privileges:true]`.

**Trade-off:** Any Python process invoked with that interpreter inside the `sensor` container inherits `CAP_NET_RAW`. To mitigate this:
- The `sensor` container runs **only** the minimal DNS sensor (no web server, no database credentials, no user-facing endpoints).
- It communicates with `api/` solely over HTTP using an ingest-scoped `X-API-Key`.
- If live capture is not needed (e.g., PCAP replay or simulator), `CAP_NET_RAW` is never exercised.
