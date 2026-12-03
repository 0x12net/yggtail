FROM debian:bookworm AS systemd
ENV container=docker
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd kmod && rm -rf /var/lib/apt/lists/* && groupadd --system yggtail
CMD ["/lib/systemd/systemd"]

FROM alpine:3 AS openrc
RUN apk add --no-cache openrc && addgroup -S yggtail
# Supply a real PID 1 to reap background services.
CMD ["/sbin/init"]

FROM debian:bookworm AS busybox
RUN apt-get update && apt-get install -y --no-install-recommends busybox-static && rm -rf /var/lib/apt/lists/* && groupadd --system yggtail \
    && mkdir -p /busybox && /bin/busybox --install -s /busybox \
    && printf '::sysinit:/bin/true\n::shutdown:/etc/init.d/S42yggtail stop\n' > /etc/inittab
ENV PATH=/busybox:/usr/bin:/sbin:/bin
CMD ["/bin/busybox","init"]
