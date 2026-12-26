FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nfs-ganesha nfs-ganesha-vfs rpcbind nfs-common netbase procps openssh-client gnupg \
 && rm -rf /var/lib/apt/lists/*
COPY ganesha.conf /etc/ganesha/ganesha.conf
COPY ganesha.d/ /etc/ganesha/ganesha.d/
COPY seed.sh /usr/local/bin/lab-seed
COPY seed.d/ /usr/local/lib/lab-seed.d/
COPY ganesha-entrypoint.sh /usr/local/bin/lab-entrypoint
COPY mount-ext4.sh /usr/local/bin/lab-mount-ext4
COPY lab-ready /usr/local/bin/lab-ready
COPY lab-control /usr/local/bin/lab-control
RUN chmod 0755 /usr/local/bin/lab-seed /usr/local/bin/lab-mount-ext4 /usr/local/bin/lab-entrypoint /usr/local/bin/lab-ready /usr/local/bin/lab-control
ENTRYPOINT ["/usr/local/bin/lab-entrypoint"]
