FROM php:8.3-cli
WORKDIR /app
COPY . /app
RUN printf 'session.cookie_httponly=0\nsession.use_strict_mode=0\nsession.gc_maxlifetime=1200\nexpose_php=1\ndisplay_errors=0\n' > /usr/local/etc/php/conf.d/clinic.ini
EXPOSE 8080
CMD ["php", "-S", "0.0.0.0:8080", "-t", "/app/public"]
