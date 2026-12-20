FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install --no-install-recommends -y \
    python3 ca-certificates libpng16-16t64 libpixman-1-0 libglib2.0-0t64 \
    libjpeg62-turbo libepoxy0 libnuma1 libusb-1.0-0 libudev1 libfdt1 \
    libgbm1 libvulkan1 libzstd1 zlib1g libncursesw6 libgnutls30t64 \
    libaio1t64 liburing2 libasound2t64 libbpf1 libdaxctl1 libpmem1 \
    libfuse3-4 libvirglrenderer1 libsasl2-2 mesa-vulkan-drivers vulkan-tools \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/gr86 /opt/data /opt/out
WORKDIR /opt/vmvga
