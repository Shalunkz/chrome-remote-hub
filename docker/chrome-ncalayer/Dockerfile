FROM lscr.io/linuxserver/chrome:latest

LABEL maintainer="Chrome Remote Hub"
LABEL description="Google Chrome (KasmVNC) + NCALayer + KZ NCA Root Certificates"

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=Asia/Almaty
ENV LC_ALL=ru_RU.UTF-8
ENV LANG=ru_RU.UTF-8
ENV LANGUAGE=ru_RU.UTF-8

# Установка зависимостей: Java (для NCALayer), NSS tools (certutil для Chrome),
# русские шрифты, лёгкий файловый менеджер для работы с .p12 и загрузками.
RUN mkdir -p /usr/share/man/man1 && apt-get update && apt-get install -y --no-install-recommends \
    default-jre \
    libnss3-tools \
    ca-certificates \
    curl \
    wget \
    unzip \
    xxd \
    locales \
    fonts-dejavu-core \
    fonts-liberation \
    fonts-noto-core \
    pcmanfm \
    openbox \
    tint2 \
    xdg-utils \
    procps \
    && sed -i '/ru_RU.UTF-8/s/^# //g' /etc/locale.gen \
    && locale-gen ru_RU.UTF-8 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Каталоги для NCALayer и сертификатов НУЦ РК
RUN mkdir -p /opt/ncalayer /usr/local/share/ca-certificates/nca-rk

# Скрипты установки сертификатов и загрузки NCALayer во время сборки
COPY scripts/install-nca-certs.sh /usr/local/bin/install-nca-certs.sh
COPY scripts/install-ncalayer.sh /usr/local/bin/install-ncalayer.sh
COPY scripts/start-ncalayer.sh /usr/local/bin/start-ncalayer.sh
COPY scripts/chrome-watchdog.sh /usr/local/bin/chrome-watchdog.sh
COPY config/tint2rc /etc/tint2rc
COPY custom-cont-init.d/99-ncalayer-setup /custom-cont-init.d/99-ncalayer-setup

RUN chmod +x /usr/local/bin/install-nca-certs.sh \
    /usr/local/bin/install-ncalayer.sh \
    /usr/local/bin/start-ncalayer.sh \
    /usr/local/bin/chrome-watchdog.sh \
    /custom-cont-init.d/99-ncalayer-setup

# Скачиваем корневые сертификаты НУЦ РК и дистрибутив NCALayer (Linux) при сборке образа.
# Если на момент сборки pki.gov.kz недоступен, сборка не падает, а пробует докачать при старте.
RUN /usr/local/bin/install-nca-certs.sh --system-only || true
RUN /usr/local/bin/install-ncalayer.sh || true
