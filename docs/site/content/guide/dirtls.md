---
title: 部署 DirTLS：自己的域名和证书
sidebar_label: 部署 DirTLS
sidebar_position: 2
description: 当前最推荐的方案，从申请证书到确认生效．
---

# 部署 DirTLS：自己的域名和证书

这是当前最推荐的方案．服务端使用自己的域名、真实的证书和一个真实的网站：

- 没有密钥的人打开你的域名，看到的是正常的网站和有效的证书．
- 域名确实指向这台服务器．借用别人的网站时，查询 DNS 就会发现网站不在你的 IP 上．
- 不依赖别人的网站．对方改版、停用 TLS 1.3 或限制访问时，你的节点不受影响．

原理见 [REALITY / Vision / DirTLS](/docs/protocols/dirtls/)．没有域名时，见[不用自己的域名](#bu-yong-zi-ji-de-yu-ming)．

## 1. 准备域名

添加一条 `A` 记录，把域名指向服务器的 IP，下文用 `www.example.com` 代替．

- 使用 Cloudflare 时，把这条记录设为“仅 DNS”（灰色云朵）．经过 CDN 的连接无法使用．
- 在防火墙和云服务商的安全组中放行 TCP `80` 和 `443`．`80` 只用于申请和续期证书．

## 2. 申请证书

以 Debian / Ubuntu 上的 certbot 为例：

```sh
sudo apt install certbot
sudo certbot certonly --standalone -d www.example.com \
  --deploy-hook 'systemctl reload calibox-core || true'
```

证书保存在 `/etc/letsencrypt/live/www.example.com/`．certbot 会自动续期，续期后由 `--deploy-hook` 让 Calibox 重新读取证书．

## 3. 准备网站

在服务器本机的 `127.0.0.1:8080` 运行一个 HTTP 网站．它是陌生人看到的内容，请放上真实的页面，不要留着默认的欢迎页．以 nginx 为例，保存为 `/etc/nginx/conf.d/cover.conf`：

```nginx
server {
    listen 127.0.0.1:8080;
    server_name www.example.com;
    root /var/www/cover;
}
```

nginx 默认的站点会占用 `80` 端口，使证书无法续期，需要删除：

```sh
sudo rm -f /etc/nginx/sites-enabled/default
sudo systemctl reload nginx
curl -H 'Host: www.example.com' http://127.0.0.1:8080/   # 应当返回你的页面
```

## 4. 生成密钥

```sh
calibox-core keygen reality   # 一对密钥：private-key 填服务端，public-key 填客户端
openssl rand -hex 4           # short-id，两端相同
openssl rand -hex 16          # DirTLS 密钥，两端相同
uuidgen                       # UUID，两端相同，每个用户一个
```

## 5. 服务端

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
            secret: '<DirTLS 密钥>'
          http-target:
            dest: '127.0.0.1:8080'
            cert-file: /etc/letsencrypt/live/www.example.com/fullchain.pem
            key-file: /etc/letsencrypt/live/www.example.com/privkey.pem

route:
  - DST-GEOIP,LAN,REJECT    # 不让客户端访问服务器的内网
  - MATCH,DIRECT
```

`http-target` 代替了 `target`，两者只能写一个．多人使用时，给每个人单独的 `uuid`．

按[检查和启动](/docs/guide/choose/#jian-cha-he-qi-dong)启动，然后用浏览器打开 `https://www.example.com`，应当看到你的网站，证书有效．

## 6. 客户端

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
            secret: '<DirTLS 密钥>'

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,my-server
```

## 7. 确认已经生效

网页能打开不代表 DirTLS 已经生效，它不可用时会退回 REALITY 和 Vision．在客户端把日志设为 `debug`，访问几个 HTTPS 网站：

```yaml
config:
  log-level: debug
```

出现 `dirtls client splice negotiated` 或 `dirtls splice negotiated` 就是已经生效．个别连接显示 `dirtls REALITY fallback negotiated` 是正常的．一直没有前两种时，按[排查表](/docs/protocols/dirtls/#que-ren-yi-jing-sheng-xiao)检查．确认后把日志改回默认．

## 常见问题

| 现象 | 检查 |
| --- | --- |
| 浏览器打不开自己的网站 | 域名是否指向服务器，`443` 是否放行，云朵是否为灰色 |
| 浏览器看到 `502` | `127.0.0.1:8080` 上的网站没有运行 |
| 网站正常，但客户端连不上 | 两端的时钟、`public-key`、`short-id` 和 `server-name` |
| 服务启动失败，提示读不到证书 | 路径是否正确，服务是否有权读取该文件 |

## 不用自己的域名

去掉 `http-target`，改为借用一个支持 TLS 1.3 的网站，两端的 `server-name` 都写它的域名：

```yaml
config:
  server-names: [www.example.org]
  target: 'www.example.org:443'
```

选择与服务器在同一机房或同一地区、不经过 CDN 的网站．完整示例见[启用 DirTLS](/docs/protocols/dirtls/#qi-yong-dirtls)．
