# LibHdHomerun Docker Image

Silicondust [libhdhomerun](https://github.com/Silicondust/libhdhomerun) library and `hdhomerun_config` command-line utility for HDHomeRun TV tuners, packaged as a small container. Discover, configure and control your tuners without building the library on your host.

Full documentation, source code and issue tracker: **[github.com/lferrarotti74/LibHdHomerun-Docker](https://github.com/lferrarotti74/LibHdHomerun-Docker)**

## Quick Start

```bash
# Discover HDHomeRun devices on your network
docker run --rm --network host lferrarotti74/libhdhomerun-docker:latest /libhdhomerun/hdhomerun_config discover

# Query a device by IP address
docker run --rm --network host lferrarotti74/libhdhomerun-docker:latest /libhdhomerun/hdhomerun_config 192.168.1.100 get /sys/version
```

`--network host` is needed for device discovery, which uses broadcast on your local network. You can also address a device directly by IP address.

## Docker Compose

```yaml
services:
  hdhomerun-config:
    image: lferrarotti74/libhdhomerun-docker:latest
    network_mode: host
    command: ["/libhdhomerun/hdhomerun_config", "discover"]
```

## Tags

| Tag | Description |
| --- | --- |
| `latest` | Most recent build of the `main` branch. Rebuilt daily to pick up base image and package security updates. |
| `ubuntu-update-YYYY-MM-DD` | Snapshot of the daily scheduled rebuild on that date. |

The image is published for `linux/amd64` and `linux/arm64`. It is also available from GitHub Container Registry as `ghcr.io/lferrarotti74/libhdhomerun-docker`.

## Image details

- Based on Ubuntu 26.04, built in multiple stages and flattened into a `scratch` image
- `hdhomerun_config` and `libhdhomerun.so` are installed in `/libhdhomerun` (also the working directory)
- Runs as the non-root user `1001:1001`
- The default command is `tail -f /dev/null`, which keeps the container alive for `docker exec`; pass your own command to run `hdhomerun_config` directly

## Common commands

```bash
hdhomerun_config discover                       # find devices
hdhomerun_config <id|ip> get /sys/model         # read a value
hdhomerun_config <id|ip> set /tuner0/channelmap us-bcast
hdhomerun_config <id|ip> scan /tuner0           # scan for channels
hdhomerun_config <id|ip> save /tuner0 file.ts   # save a stream
```

Run these inside the container as `/libhdhomerun/hdhomerun_config ...`.

## Support

Report problems at [github.com/lferrarotti74/LibHdHomerun-Docker/issues](https://github.com/lferrarotti74/LibHdHomerun-Docker/issues). For device questions see [Silicondust support](https://www.silicondust.com/support/).

Licensed under the MIT License.
<!-- ci test -->
