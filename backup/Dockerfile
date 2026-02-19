FROM alpine:3.20

RUN apk add --no-cache postgresql-client bash tzdata

WORKDIR /opt/backup
COPY backup.sh /opt/backup/backup.sh
COPY crontab /etc/crontabs/root
RUN chmod +x /opt/backup/backup.sh && mkdir -p /backups

CMD ["crond", "-f", "-l", "2"]
