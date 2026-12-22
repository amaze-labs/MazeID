# eapol_test (RADIUS/EAP client) built from wpa_supplicant source; not packaged in Alpine.
FROM alpine:3.20 AS build
ARG WPA_VERSION=2.11
RUN apk add --no-cache build-base openssl-dev linux-headers curl
WORKDIR /src
RUN curl -fsSLO https://w1.fi/releases/wpa_supplicant-${WPA_VERSION}.tar.gz \
 && tar xzf wpa_supplicant-${WPA_VERSION}.tar.gz --strip-components=1
WORKDIR /src/wpa_supplicant
RUN printf '%s\n' CONFIG_DRIVER_NONE=y CONFIG_EAPOL_TEST=y CONFIG_TLS=openssl \
      CONFIG_IEEE8021X_EAPOL=y CONFIG_EAP_TLS=y CONFIG_EAP_TTLS=y CONFIG_EAP_MD5=y \
      CONFIG_EAP_MSCHAPV2=y CONFIG_EAP_PEAP=y CONFIG_EAP_GTC=y CONFIG_EAP_LEAP=y \
      CONFIG_NO_RANDOM_POOL=y > .config \
 && make -j4 eapol_test

FROM alpine:3.20
RUN apk add --no-cache openssl libgcc bash freeradius-radclient
COPY --from=build /src/wpa_supplicant/eapol_test /usr/local/bin/eapol_test
