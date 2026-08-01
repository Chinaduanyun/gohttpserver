# gohttpserver

一个单二进制的 HTTP 文件服务器：目录浏览、上传、下载、打包 zip、全文件名搜索、
Android/iOS 安装包解析与二维码安装。

> Personal fork of [codeskyblue/gohttpserver](https://github.com/codeskyblue/gohttpserver)
> (upstream is no longer maintained). This README is in Chinese; the original
> English one lives upstream. The fork is hardened for personal use: OpenID /
> oauth2-proxy login removed, several security fixes, dependencies and toolchain
> modernized. See [与上游的区别](#与上游的区别).

![screen](testdata/filetypes/gohttpserver.gif)

---

## 目录

- [特性](#特性)
- [与上游的区别](#与上游的区别)
- [安装](#安装)
- [快速开始](#快速开始)
- [命令行选项](#命令行选项)
- [配置文件](#配置文件)
- [目录级权限：.ghs.yml](#目录级权限ghsyml)
- [用 curl 上传](#用-curl-上传)
- [搜索语法](#搜索语法)
- [部署建议](#部署建议)
- [安全说明](#安全说明)
- [Docker](#docker)
- [开发](#开发)
- [已知限制](#已知限制)
- [LICENSE](#license)

---

## 特性

- 单个静态二进制，前端资源用 `go:embed` 打包在里面，不依赖外部文件
- 目录浏览 / 面包屑 / 主题（black、green、cyan）
- 上传（可选 token 授权）、新建目录、删除
- 上传 zip 时可自动解压（`unzip=true`）
- 目录打包成 zip 下载
- README.md 预览、文件类型图标
- 全局文件名搜索（后台每 10 分钟建一次索引）
- 下载链接二维码
- Android `.apk` 解析包名/版本；Apple `.ipa` 自动生成 plist，iPhone 扫码直装（需 https）
- 内置视频播放页
- HTTP Basic Auth
- `.ghs.yml` 做目录级权限（类似 `.htaccess`）
- 支持挂在反向代理的子路径下（`--prefix`）

## 与上游的区别

这是个人自用 fork，主线是**减法**：

**删掉的**

- OpenID 登录、oauth2-proxy 集成：上游那套路由注册在从未被挂载的
  `http.DefaultServeMux` 上，`/-/login`、`/-/user` 一直是 404，也就是说
  「开了鉴权」其实是个假象；另外它的 session 密钥硬编码在开源代码里，
  任何人都能离线伪造身份绕过 `.ghs.yml` 的 per-user 授权。整套删除，
  认证只保留 Basic Auth
- Google Analytics 默认上报（原来默认打到上游作者的统计账号）
- 默认的第三方 plistproxy（heroku 免费层早已停服）
- 一批死代码：`res.go`、从未注册路由的 `hUnzip` / `hFileOrDirectory`、
  heroku 的 `Procfile` 等

**修掉的安全问题**

- Zip Slip：上传含 `../../x` 的 zip 可以写文件到 root 之外（≈ 拿 shell）
- `.ghs.yml` 里的上传 token 被原样序列化进匿名可见的目录列表 JSON
- 硬编码 session 密钥可伪造任意用户身份
- 没有任何超时、上传没有体积上限
- CORS 默认全开，且 `OPTIONS` 在鉴权之前就返回
- 符号链接可以逃逸出 root（可读 `/etc` 等）
- `DELETE /` 能清空整个 root
- token 走 URL query，会进 access log / 浏览器历史 / Referer
- 上传响应回显服务器绝对路径
- 新建目录权限 0777
- 三处并发竞态（其中两处会让进程直接 panic 退出）

**新增的**

- `--max-upload-size`、`--cors`（默认关）、`--follow-symlinks`（默认关）、
  `--readonly`
- 安全响应头：CSP、`X-Content-Type-Options: nosniff`、`Referrer-Policy`、
  `X-Frame-Options`；非白名单类型强制 `Content-Disposition: attachment`

**工程侧**

- Go 1.26；依赖全部升到当前稳定版；去掉 kingpin / go-accesslog /
  dockerignore / go-yaml 镜像 fork 等无维护依赖
- CI 跑 build / vet / `test -race` / govulncheck / golangci-lint
- 三个 Dockerfile 合并成一个多阶段文件，非 root 运行，支持 buildx 多架构

## 安装

从 [Releases](https://github.com/Chinaduanyun/gohttpserver/releases) 下载二进制，或者：

```bash
go install github.com/codeskyblue/gohttpserver@latest
```

或者用 Docker，见 [Docker](#docker) 一节。

## 快速开始

```bash
# 只读分享当前目录，监听 8000
gohttpserver -r ./ --port 8000

# 允许上传
gohttpserver -r ./pub --upload

# 只监听本机，交给反向代理暴露（推荐）
gohttpserver -r /srv/pub --addr 127.0.0.1:8200 --xheaders

# 带 Basic Auth
gohttpserver -r /srv/pub --auth-type http --auth-http alice:secret
```

`gohttpserver --help` 看全部选项，`gohttpserver --version` 看版本。

## 命令行选项

长短选项都支持 `-flag` 和 `--flag` 两种写法。

| 选项 | 默认 | 说明 |
|---|---|---|
| `--conf <path>` | 空 | yaml 配置文件路径 |
| `-r`, `--root <dir>` | `./` | 要分享的根目录 |
| `--prefix <path>` | 空 | URL 前缀，挂在反代子路径时用，例如 `/foo` |
| `--port <n>` | `8000` | 监听端口 |
| `-a`, `--addr <addr>` | 空 | 监听地址，例如 `127.0.0.1:8000`；给了它就忽略 `--port` |
| `--cert <file>` / `--key <file>` | 空 | 两个都给就用 HTTPS 直接监听 |
| `--auth-type <type>` | 空 | 只支持 `http`（Basic Auth）；空=不鉴权 |
| `--auth-http <user:pass>` | — | Basic Auth 账号，可重复多次 |
| `--theme <name>` | `black` | `black` / `green` / `cyan` |
| `--title <str>` | `Go HTTP File Server` | 页面标题 |
| `--upload` | 关 | 允许上传和新建目录 |
| `--delete` | 关 | 允许删除 |
| `--readonly` | 关 | 强制关掉上传和删除，**优先级高于一切**（含 `.ghs.yml`） |
| `--max-upload-size <size>` | `1GB` | 单次上传上限，支持 `500MB`/`1.5GiB`；`0` = 不限。超了返回 413 |
| `--cors <origins>` | 空（关） | 逗号分隔的允许来源白名单，不支持 `*` |
| `--follow-symlinks` | 关 | 跟随指向 root 之外的符号链接（**不安全**） |
| `--xheaders` | 关 | 信任 `X-Forwarded-*`，**只在反向代理后面开** |
| `--no-index` | 关 | 关掉后台搜索索引（大目录省 IO，代价是搜索失效） |
| `--deep-path-max-depth <n>` | `5` | 单链子目录折叠显示的最大层数，`-1` = 不折叠 |
| `-p`, `--plistproxy <url>` | 空（关） | ipa 安装用的 plist 代理，见下方警告 |
| `--google-tracker-id <id>` | 空（关） | Google Analytics ID，**建议保持为空** |
| `--debug` | 关 | 启动时打印解析后的完整配置 |
| `--version` | — | 打印版本信息后退出 |

关于 HTTP 超时：服务端设了 `ReadHeaderTimeout` 10s（防 Slowloris）、
`IdleTimeout` 120s、`MaxHeaderBytes` 1MiB。**故意不设** `ReadTimeout` /
`WriteTimeout`——那两个会把大文件的上传/下载拦腰截断。

## 配置文件

```bash
gohttpserver --conf config.yml
```

优先级：**命令行 > 配置文件 > 内置默认值**。参考 [testdata/config.yml](testdata/config.yml)。

```yaml
---
addr: ":8200"
root: "/srv/pub"
prefix: ""
title: "我的文件站"
theme: green
xheaders: true
upload: false
delete: false
readonly: false
max-upload-size: "1GB"
cors: ""                 # 留空 = 完全关闭 CORS
follow-symlinks: false
no-index: false
deep-path-max-depth: 5
plistproxy: ""
google-tracker-id: ""
debug: false
cert: ""
key: ""
auth:
  type: http
  http:
    - "alice:secret"
    - "bob:hunter2"
```

## 目录级权限：.ghs.yml

在任意子目录放一个 `.ghs.yml`，对该目录及其子目录生效；子目录可以只覆盖自己
写了的字段，没写的从父目录继承。

```yaml
---
upload: false
delete: false
users:
  - token: 4567gf8asydhf293r23r
    upload: true
    delete: true
accessTables:
  - regex: block\.file
    allow: false
  - regex: visual\.file
    allow: true
```

- `upload` / `delete`：该目录的默认权限
- `users`：**纯 token 授权**。带上匹配的 token 就用这条规则里的
  upload/delete，覆盖上面的默认值。
  （上游那个 `email` 字段只和已被删除的 OpenID 登录配合工作，现在写了也没用，
  会被安全忽略）
- `accessTables`：按正则决定文件是否出现在目录列表里，自上而下第一条命中为准

例如下面的结构里，带 token 的人能在 `foo` 里传/删，在 `bar` 里不能：

```
root
├── foo
│   ├── .ghs.yml
│   └── world.txt
└── bar
    └── hello.txt
```

安全相关的两点：

- `.ghs.yml` 本身不会出现在目录列表里，也不能被下载或用 `?op=info` 探测
- token 不会出现在给浏览器的任何响应里；目录列表的 `auth` 字段只回
  `{"upload": bool, "delete": bool}` 两个布尔

`--readonly` 优先级高于 `.ghs.yml`：开了它以后，即使 token 规则写着
`upload: true` 也一样传不上去。

## 用 curl 上传

```bash
# 传到 somedir
curl -F file=@foo.txt localhost:8000/somedir
# {"success":true,"destination":"somedir/foo.txt"}

# 带 token —— 推荐放在请求头里，这样不会进 access log / 浏览器历史 / Referer
curl -F file=@foo.txt -H "X-Upload-Token: 4567gf8asydhf293r23r" localhost:8000/somedir

# 放在表单 body 里也行
curl -F file=@foo.txt -F token=4567gf8asydhf293r23r localhost:8000/somedir

# ⚠️ ?token=... 查询参数已被**明确拒绝**（会 403）

# 改名上传
curl -F file=@foo.txt -F filename=hi.txt localhost:8000/somedir

# 上传 zip 并自动解压（解压完 zip 本身会被删掉）
curl -F file=@pkg.zip -F unzip=true localhost:8000/somedir

# 新建目录
curl -X POST localhost:8000/somedir/newdir

# 删除
curl -X DELETE localhost:8000/somedir/foo.txt
```

文件名里不允许出现 `\ / : * < > |`，也不允许是 `.` 或 `..`。

解压时的保护：拒绝逃出目标目录的条目（Zip Slip）、拒绝符号链接条目、
条目数上限 10000、解压总大小上限 4GiB。

## 搜索语法

空格分隔多个关键词，`-` 前缀表示排除：

- `hello world` — 同时包含 `hello` 和 `world`
- `hello -world` — 包含 `hello` 但不包含 `world`

搜索基于后台索引，索引每 10 分钟全量重建一次，所以刚传上去的文件可能要等
一会儿才搜得到。`--no-index` 会彻底关掉这个功能。

## 部署建议

**推荐形态：进程只监听内网 / 回环地址，由 nginx 或 caddy 做 TLS 终止和公网暴露。**
不建议把这个进程直接怼到公网上。

```bash
gohttpserver --root /srv/pub --addr 127.0.0.1:8200 --xheaders
```

`--xheaders` 是必须的：TLS 在反代那边终止，进程自己看到的永远是明文 http，
不透传协议的话 ipa 安装链接和视频播放地址会生成成 `http://`。

### nginx

```nginx
server {
  listen 443 ssl;
  server_name files.example.com;

  ssl_certificate     /etc/letsencrypt/live/files.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/files.example.com/privkey.pem;

  location / {
    proxy_pass http://127.0.0.1:8200;
    proxy_redirect off;

    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    # 用 $remote_addr 覆盖写，而不是 $proxy_add_x_forwarded_for 追加：
    # 追加会把客户端自己预置的一段留在链首，而本服务取的正是最左边那一项。
    # 详见「安全说明 / --xheaders 的信任边界」。
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;

    # 大文件上传必须的两条：
    client_max_body_size 0;          # 0 = 不限；真正的上限交给 --max-upload-size
    proxy_request_buffering off;     # 不要先把整个上传缓存到磁盘再转发

    # 大文件下载/上传耗时长，别让代理超时把连接掐了
    proxy_read_timeout  1h;
    proxy_send_timeout  1h;
  }
}
```

挂在子路径下（例如 `https://files.example.com/foo/`）：

```bash
gohttpserver --prefix /foo --addr 127.0.0.1:8200 --xheaders
```

```nginx
  location /foo {
    proxy_pass http://127.0.0.1:8200;
    # 其余 proxy_set_header / client_max_body_size 同上
  }
```

注意 `proxy_pass` 后面**不要**加结尾的 `/`——服务端自己会剥掉 `--prefix`，
nginx 再剥一次就对不上了。

### caddy

```caddyfile
files.example.com {
	reverse_proxy 127.0.0.1:8200 {
		# Caddy 默认就会带上 X-Forwarded-For / X-Forwarded-Proto / X-Forwarded-Host，
		# 服务端记得加 --xheaders。
		# 下面这行是覆盖写：Caddy 默认是"追加"，客户端预置的一段会留在链首，
		# 而本服务取最左边那一项。详见「安全说明 / --xheaders 的信任边界」。
		header_up X-Forwarded-For {remote_host}

		transport http {
			read_timeout 1h
			write_timeout 1h
		}
	}

	# Caddy 默认不缓冲请求体，大文件上传开箱即用，无需额外配置。
	# 需要限制体积的话（一般交给 --max-upload-size 就行）：
	# request_body {
	# 	max_size 1GB
	# }
}
```

子路径版本：

```caddyfile
files.example.com {
	handle_path /foo/* {
		# handle_path 会剥掉 /foo，所以服务端**不要**再加 --prefix
		reverse_proxy 127.0.0.1:8200
	}
}
```

或者保留前缀（服务端加 `--prefix /foo`）：

```caddyfile
files.example.com {
	handle /foo/* {
		reverse_proxy 127.0.0.1:8200
	}
}
```

### systemd

```ini
[Unit]
Description=gohttpserver
After=network.target

[Service]
# 专用低权限账号，见「安全说明」
User=ghs
Group=ghs
ExecStart=/usr/local/bin/gohttpserver --root /srv/pub --addr 127.0.0.1:8200 --xheaders
Restart=on-failure

# 进程只需要读写 /srv/pub，其它地方一律只读
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ReadWritePaths=/srv/pub

[Install]
WantedBy=multi-user.target
```

## 安全说明

### 危险开关

这几个开关会实实在在扩大攻击面，公网暴露时请逐个想清楚：

| 开关 | 风险 |
|---|---|
| `--upload` | **默认没有任何鉴权**。不配 `--auth-type http` 或 `.ghs.yml` token 的话，任何访客都能往你的磁盘写文件。真要开，建议同时限制 `--max-upload-size` |
| `--delete` | 任何访客都能删文件。root 目录本身删不掉，但里面的东西可以被清空 |
| `--cors` | 允许指定来源的网页跨域读你的目录列表和文件内容。个人自用基本用不到，保持关闭 |
| `--follow-symlinks` | 关掉了「符号链接不许逃出 root」的保护。如果 root 目录内容不完全由你控制（比如它就是上传目录），等价于任意文件读取 |
| `--google-tracker-id` | 把你私有文件站的访问情况上报给第三方 |
| `--plistproxy` | 把你的服务器 URL 和文件路径 POST 给第三方服务。上游默认指向的那个 heroku 实例早已停服 |

临时对外分享时，`--readonly` 是一键降权开关：上传和删除全关，且 `.ghs.yml`
里的 token 规则也翻不回来。

### 运行账号与目录

**用独立的低权限系统账号跑，root 目录用 bind mount 限死。** 这一条不改代码就能
拿到最大的安全收益：即使将来又冒出一个写文件类的漏洞，危害也从「写
`~/.ssh/authorized_keys` 拿 shell」降到「污染分享目录」。

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ghs
sudo mkdir -p /srv/pub
sudo chown ghs:ghs /srv/pub
```

不要让这个账号对自己的 home、`/etc`、systemd unit 目录有写权限。
配合上面 systemd 单元里的 `ProtectSystem=strict` + `ReadWritePaths` 更稳。

### `--xheaders` 的信任边界

`--xheaders` 会**无条件信任** `X-Forwarded-For` / `X-Real-IP` /
`X-Forwarded-Proto`：谁发的头就认谁。HTTP 头是客户端可以随便写的，服务端没有
任何办法区分「反向代理加的」和「客户端自己伪造的」。

所以只要有人**能直连服务端口**，他就能：

- 用 `X-Forwarded-For: 1.2.3.4` 把 access log 里的来源 IP 改成任意值
- 用 `X-Forwarded-Proto: https` 让服务端以为连接是加密的（影响它生成的
  下载链接、ipa 安装链接等）

「内网跑 + 反代暴露」也不豁免：只要内网里别的机器能连上这个端口就能伪造。

**开了 `--xheaders`，就必须让服务只监听回环或单个内网地址，由反向代理独占
访问**，这也是快速开始里 `--addr 127.0.0.1:8200` 那个例子的真正原因——
不是为了少占端口，是为了让「只有反代能连上」在网络层成立：

```bash
# 对：只有本机（即反代）连得上，X-Forwarded-* 只可能来自反代
./gohttpserver --addr 127.0.0.1:8200 --xheaders

# 错：全网可直连，--xheaders 提供的 IP 和协议随便谁都能伪造
./gohttpserver --addr :8200 --xheaders
```

反代那边也要把这些头**覆盖写**而不是追加，nginx 用
`proxy_set_header X-Forwarded-For $remote_addr;`（而不是
`$proxy_add_x_forwarded_for`），否则客户端预置的一段仍会留在链首——本服务取的
正是最左边那一项。

做不到独占访问就别开 `--xheaders`：日志里记真实 peer IP 虽然都是反代地址，
但至少不会骗人。

### 其它

- 认证只有 **HTTP Basic Auth** 一种。它是明文传密码的，**必须**配 HTTPS
  （自己 `--cert/--key`，或者交给反向代理）。需要 SSO 就在前面挂
  oauth2-proxy 之类的东西
- `.ghs.yml` 的 token 是长期有效的明文口令，写在服务器上；泄露了就换一个
- 内网 / Tailscale 里跑是最省事的方案，能不暴露公网就别暴露
- 上传的 HTML / SVG 不会在本站域名下被当作活动内容执行。原始文件下载分三档：
  - 图片 / 音视频 / pdf / `.txt` `.md` `.log`：内联，类型按扩展名给
  - 源码与配置文本（`.go` `.py` `.json` `.yaml` `.sh` `.sql` `.diff`、
    `Dockerfile` `Makefile` `LICENSE` 等）：内联，但**强制**
    `Content-Type: text/plain; charset=utf-8`。这一步是必须的——`http.ServeFile`
    对不认识的扩展名会做内容嗅探，一个以 `<html>` 开头的 `.go` 会被判成
    `text/html`（`nosniff` 只约束浏览器，管不住服务端自己声明的类型）
  - 其余一切（`.html` `.svg` `.xml` `.xhtml` `.xsl` 及所有未知扩展名）：强制
    `Content-Disposition: attachment`

  另外全站带 `nosniff` 和 CSP。任何文件加 `?download=true` 都能强制下载

## Docker

```bash
# 分享当前目录
docker run -it --rm -p 8000:8000 -v "$PWD:/app/public" --name gohttpserver gohttpserver

# 带 Basic Auth
docker run -it --rm -p 8000:8000 -v "$PWD:/app/public" --name gohttpserver \
  gohttpserver \
  --auth-type http --auth-http alice:secret --auth-http bob:hunter2
```

容器里以 uid/gid `10001` 运行（非 root），挂载的目录要让这个 uid 可读；
需要上传的话还得可写：

```bash
sudo chown -R 10001:10001 /srv/pub
```

自己构建：

```bash
# 本机架构
docker build -t gohttpserver .

# 多架构（不需要装 qemu：运行阶段没有任何 RUN，Go 自己交叉编译）
docker buildx build --platform linux/amd64,linux/arm64 \
  -t you/gohttpserver:latest --push .
```

前端资源已经 `go:embed` 进二进制，镜像里不需要 assets 目录。

## 开发

```bash
go build ./...
go vet ./...
go test -race ./...

# CI 里还会跑这两个
go install golang.org/x/vuln/cmd/govulncheck@latest && govulncheck ./...
golangci-lint run ./...
```

带版本信息的多平台构建见 [build.sh](build.sh)，正式发版走
[.goreleaser.yml](.goreleaser.yml)（打 tag 触发）。

主题定义在 [assets/themes](assets/themes)。前端目前还是 Vue 1.x + jQuery +
Bootstrap 3 的老栈。

## 已知限制

- 搜索索引每 10 分钟对整个 root 做一次全量遍历；root 很大的话是持续的磁盘压力，
  介意就加 `--no-index`
- `.ghs.yml` 每次请求都会从当前目录逐层读到 root，没有缓存
- 前端依赖是 2016 年前后的版本（jQuery 3.1、Bootstrap 3.3、Vue 1.0、
  Underscore 1.8、moment 等），有已知 CVE，尚未升级
- `--prefix` 下，ipa 安装页（`assets/ipa-install.html`）和
  `assets/js/index.js` 里还有几处写死的 `/-/assets/`、`/-/ipa/link`、
  `/-/sysinfo`，没带前缀，会 404
- 上游 `/-/unzip/...`（从 zip 里直接取单个文件）的路由从来没注册过，
  本 fork 已把对应的死代码删掉
- 上传 zip 自动解压时，解出来的文件权限**照抄 zip 条目里记录的权限**。
  python `zipfile.writestr()` 造的条目会显式记成 `0600`，所以解出来也是 `0600`
  ——不是 bug，是刻意保留归档里的原始权限。服务进程自己是属主，读写不受影响；
  别的账号要读的话自己 `chmod`。（若条目没记权限，则按进程 umask）

## LICENSE

[MIT](LICENSE)
