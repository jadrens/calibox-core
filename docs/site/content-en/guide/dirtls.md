---
title: Deploy DirTLS with your own domain and certificate
sidebar_label: Deploy DirTLS
sidebar_position: 2
description: The recommended setup, from the certificate to checking that it works.
---

# Deploy DirTLS with your own domain and certificate

This is the recommended setup. The server uses your own domain, a real certificate and a real website:

- Anyone without the key who opens your domain sees a normal website with a valid certificate.
- The domain really points to this server. If you borrow the website of someone else, a DNS query shows that it is not at your IP.
- You do not depend on another website. If it changes, drops TLS 1.3 or limits access, your server keeps working.

See [REALITY / Vision / DirTLS](/docs/protocols/dirtls/) for how it works. Without a domain, see [Without your own domain](#without-your-own-domain).

## 1. Prepare the domain

Add an `A` record that points to the IP of the server. This guide uses `www.example.com`.

- With Cloudflare, set the record to "DNS only" (grey cloud). Connections through the CDN do not work.
- Allow TCP `80` and `443` in the firewall and in the security group of the provider. `80` is only for issuing and renewing the certificate.

## 2. Get a certificate

With certbot on Debian or Ubuntu:

```sh
sudo apt install certbot
sudo certbot certonly --standalone -d www.example.com \
  --deploy-hook 'systemctl reload calibox-core || true'
```

The certificate is in `/etc/letsencrypt/live/www.example.com/`. certbot renews it, and `--deploy-hook` then makes Calibox read it again.

## 3. Prepare the website

Run an HTTP website at `127.0.0.1:8080` on the server. Strangers see it, so use real pages and not a default welcome page. With nginx, save this as `/etc/nginx/conf.d/cover.conf`:

```nginx
server {
    listen 127.0.0.1:8080;
    server_name www.example.com;
    root /var/www/cover;
}
```

The default site of nginx uses port `80`, which would stop the renewal. Remove it:

```sh
sudo rm -f /etc/nginx/sites-enabled/default
sudo systemctl reload nginx
curl -H 'Host: www.example.com' http://127.0.0.1:8080/   # should return your page
```

## 4. Create the keys

```sh
calibox-core keygen reality   # a key pair: private-key for the server, public-key for the client
openssl rand -hex 4           # short-id, same on both ends
openssl rand -hex 16          # DirTLS secret, same on both ends
uuidgen                       # UUID, same on both ends, one per user
```

## 5. Server

```yaml
inbounds:
  - name: vless-in
    type: vless
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: reality
      config:
        server-names: [www.example.com]
        private-key: '<private-key>'
        short-ids: ['<short-id>']
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: '<DirTLS secret>'
          http-target:
            dest: '127.0.0.1:8080'
            cert-file: /etc/letsencrypt/live/www.example.com/fullchain.pem
            key-file: /etc/letsencrypt/live/www.example.com/privkey.pem

route:
  - DST-GEOIP,LAN,REJECT    # keeps clients out of the private network of the server
  - MATCH,DIRECT
```

`http-target` replaces `target`. Use only one of them. Give every person their own `uuid`.

[Check and start](/docs/guide/choose/#check-and-start) it, then open `https://www.example.com` in a browser. You should see your website with a valid certificate.

## 6. Client

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: my-server
    type: vless
    server: www.example.com
    port: 443
    uuid: '<UUID>'
    transport:
      type: reality
      config:
        server-name: www.example.com
        public-key: '<public-key>'
        short-id: '<short-id>'
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: '<DirTLS secret>'

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,my-server
```

## 7. Check that it is in use

Pages that load do not prove that DirTLS works, because it falls back to REALITY and Vision. Set the log of the client to `debug` and open a few HTTPS websites:

```yaml
config:
  log-level: debug
```

`dirtls client splice negotiated` or `dirtls splice negotiated` means that it is in use. `dirtls REALITY fallback negotiated` on some connections is normal. If the first two never appear, use the [table of causes](/docs/protocols/dirtls/#check-that-it-works). Set the log level back afterwards.

## Problems

| Symptom | Check |
| --- | --- |
| The browser cannot open your website | The domain points to the server, `443` is allowed, the cloud is grey |
| The browser shows `502` | The website at `127.0.0.1:8080` is not running |
| The website works, but the client does not connect | The clocks, `public-key`, `short-id` and `server-name` |
| The service does not start and cannot read the certificate | The path, and whether the service may read the file |

## Without your own domain

Remove `http-target` and borrow a website with TLS 1.3. `server-name` is its domain on both ends:

```yaml
config:
  server-names: [www.example.org]
  target: 'www.example.org:443'
```

Choose a website in the same data centre or region that does not use a CDN. See [Turn on DirTLS](/docs/protocols/dirtls/#turn-on-dirtls) for a full example.
