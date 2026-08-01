# gohttpserver (not maintained)

Alternatives

- <https://github.com/sigoden/dufs> Writtern in Rust
- <https://github.com/9001/copyparty> Writtern in Python
- <https://github.com/codeskyblue/servefs> (A new port file server project)

# doc
- Goal: Make the best HTTP File Server.
- Features: Human-friendly UI, file uploading support, direct QR-code generation for Apple & Android install package.

- 目标: 做最好的HTTP文件服务器
- 功能: 人性化的UI体验，文件的上传支持，安卓和苹果安装包的二维码直接生成。

**Binaries** can be downloaded from [this repo releases](https://github.com/codeskyblue/gohttpserver/releases/)

## Requirements
Tested with go-1.16

## Screenshots
![screen](testdata/filetypes/gohttpserver.gif)

## Features
1. [x] Support QRCode code generate
1. [x] Breadcrumb path quick change
1. [x] All assets package to Standalone binary
1. [x] Different file type different icon
1. [x] Support show or hide hidden files
1. [x] Upload support (auth by token)
1. [x] README.md preview
1. [x] HTTP Basic Auth
1. [x] Partial reload pages when directory change
1. [x] When only one dir under dir, path will combine two together
1. [x] Directory zip download
1. [x] Apple ipa auto generate .plist file, qrcode can be recognized by iphone (Require https)
1. [x] Plist proxy
1. [ ] Download count statistics
1. [x] CORS (opt-in, see [Security options](#security-options))
1. [ ] Offline download
1. [ ] Code file preview
1. [ ] Edit file support
1. [x] Global file search
1. [x] Hidden work `download` and `qrcode` in small screen
1. [x] Theme select support
1. [x] OK to working behide Nginx
1. [x] \.ghs.yml support (like \.htaccess)
1. [ ] Calculate md5sum and sha
1. [ ] Folder upload
1. [ ] Support sort by size or modified time
1. [x] Add version info into index page
1. [ ] Add api `/-/info/some.(apk|ipa)` to get detail info
1. [x] Add api `/-/apk/info/some.apk` to get android package info
1. [x] Auto tag version
1. [x] Custom title support
1. [x] Support setting from conf file
1. [x] Quick copy download link
1. [x] Show folder size
1. [x] Create folder
1. [x] Skip delete confirm when alt pressed
1. [x] Support unzip zip file when upload(with form: unzip=true)

## Installation
```bash
$ go install github.com/codeskyblue/gohttpserver@latest
```

Or download binaries from [github releases](https://github.com/codeskyblue/gohttpserver/releases)

If you are using Mac, simply run command

```bash
$ brew install codeskyblue/tap/gohttpserver
```

## Usage
Listen on port 8000 of all interfaces, and enable file uploading.

```
$ gohttpserver -r ./ --port 8000 --upload
```

Use command `gohttpserver --help` to see more usage.

## Docker Usage
share current directory

```bash
$ docker run -it --rm -p 8000:8000 -v $PWD:/app/public --name gohttpserver codeskyblue/gohttpserver
```

Share current directory with http basic auth

```bash
$ docker run -it --rm -p 8000:8000 -v $PWD:/app/public --name gohttpserver \
  codeskyblue/gohttpserver \
  --auth-type http --auth-http username1:password1 --auth-http username2:password2
```

To build image yourself, please change the PWD to the root of this repo.

```bash
$ cd gohttpserver/
$ docker build -t codeskyblue/gohttpserver -f docker/Dockerfile .
```

## Authentication options
- Enable basic http authentication

  ```sh
  $ gohttpserver --auth-type http --auth-http username1:password1 --auth-http username2:password2
  ```

  > Basic auth is the only supported authentication method. The former
  > `openid` / `oauth2-proxy` modes were removed: their routes were registered
  > on `http.DefaultServeMux` which the server never mounted, so they always
  > returned 404 while making the server look authenticated. Put the server
  > behind a reverse proxy (nginx/caddy/oauth2-proxy) if you need SSO.

- Enable upload

  ```sh
  $ gohttpserver --upload
  ```

- Enable delete and Create folder

  ```sh
  $ gohttpserver --delete
  ```

## Security options

- Limit the size of a single upload request (default `1GB`, `0` disables the
  limit). Accepts human readable sizes such as `500MB`, `1.5GB`; `KB/MB/GB/TB`
  are 1024 based. Oversized requests get a `413`.

  ```sh
  $ gohttpserver --upload --max-upload-size 200MB
  ```

- `--readonly` is a one-switch downgrade for temporary sharing: upload and
  delete are forced off and **cannot** be re-enabled by a `.ghs.yml` token rule.
  It takes priority over every other setting.

  ```sh
  $ gohttpserver --readonly
  ```

- CORS is **disabled by default**. Pass a comma separated allow-list to turn it
  on; `*` wildcards are not supported on purpose. When enabled, preflight
  `OPTIONS` requests go through HTTP basic auth like every other request.

  ```sh
  $ gohttpserver --cors https://app.example.com,https://other.example.com
  ```

- When the server runs behind a TLS-terminating reverse proxy, pass
  `--xheaders`. Only then are `X-Forwarded-Proto` / `X-Forwarded-For` trusted;
  without a proxy in front they are plain client input. The ipa install link
  and the video player need this to generate `https://` URLs, because the
  process itself only ever sees a plain http connection from the proxy.

  ```sh
  $ gohttpserver --xheaders
  ```

- Symlinks pointing outside the root directory are **rejected by default**
  (`403`) and hidden from directory listings. The root directory itself may be
  a symlink. Pass `--follow-symlinks` to get the old (unsafe) behaviour back.

  ```sh
  $ gohttpserver --follow-symlinks
  ```

The HTTP server sets `ReadHeaderTimeout` (10s, against Slowloris),
`IdleTimeout` (120s) and `MaxHeaderBytes` (1MiB). It deliberately does **not**
set `ReadTimeout`/`WriteTimeout`, because those would abort long running
uploads and downloads of large files.

## Advanced usage
Add access rule by creating a `.ghs.yml` file under a sub-directory. An example:

```yaml
---
upload: false
delete: false
users:
- token: 4567gf8asydhf293r23r
  delete: true
  upload: true
```

In this case, a request carrying that token can delete/upload files under the
directory where the `.ghs.yml` file exists, even though `upload`/`delete` are
globally false. The `users` section is pure token authorization; the removed
`email` field only ever worked together with the (now deleted) OpenID login.

see [upload with curl](#upload-with-curl)

For example, in the following directory hierarchy, users can delete/uploade files in directory `foo`, but he/she cannot do this in directory `bar`.

```
root -
  |-- foo
  |    |-- .ghs.yml
  |    `-- world.txt 
  `-- bar
       `-- hello.txt
```

User can specify config file name with `--conf`, see [example config.yml](testdata/config.yml).

To specify which files is hidden and which file is visible, add the following lines to `.ghs.yml`

```yaml
accessTables:
- regex: block.file
  allow: false
- regex: visual.file
  allow: true
```

### ipa plist proxy
This is used for a server on which https is **not** enabled. It is **disabled by
default**: enabling it POSTs your server URL and file paths to a third party.

```bash
$ gohttpserver --plistproxy=https://someproxyhost.com/
```

Test if proxy works:

```sh
$ http POST https://someproxyhost.com/plist < app.plist
{
	"key": "18f99211"
}
$ http GET https://someproxyhost.com/plist/18f99211
# show the app.plist content
```

If your ghs running behide nginx server and have https configed. plistproxy will be disabled automaticly.

### Upload with CURL
For example, upload a file named `foo.txt` to directory `somedir`

```sh
$ curl -F file=@foo.txt localhost:8000/somedir
{"destination":"somedir/foo.txt","success":true}
# upload with token (preferred: pass it in the X-Upload-Token header, so it
# never ends up in the access log, browser history or Referer headers)
$ curl -F file=@foo.txt -H "X-Upload-Token: 12312jlkjafs" localhost:8000/somedir
{"destination":"somedir/foo.txt","success":true}
# a form *body* field still works; a ?token=... query parameter does NOT
$ curl -F file=@foo.txt -F token=12312jlkjafs localhost:8000/somedir
{"destination":"somedir/foo.txt","success":true}

# upload and change filename
$ curl -F file=@foo.txt -F filename=hi.txt localhost:8000/somedir
{"destination":"somedir/hi.txt","success":true}
```

Upload zip file and unzip it (zip file will be delete when finished unzip)

```
$ curl -F file=@pkg.zip -F unzip=true localhost:8000/somedir
{"success": true}
```

Note: `\/:*<>|` are not allowed in filenames.

### Deploy with nginx
Recommended configuration, assume your gohttpserver listening on `127.0.0.1:8200`

```
server {
  listen 80;
  server_name your-domain-name.com;

  location / {
    proxy_pass http://127.0.0.1:8200; # here need to change
    proxy_redirect off;
    proxy_set_header  Host    $host;
    proxy_set_header  X-Real-IP $remote_addr;
    proxy_set_header  X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header  X-Forwarded-Proto $scheme;

    client_max_body_size 0; # disable upload limit
  }
}
```

gohttpserver should started with `--xheaders` argument when behide nginx.

Refs: <http://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size>

gohttpserver also support `--prefix` flag which will help to when meet `/` is occupied by other service. relative issue <https://github.com/codeskyblue/gohttpserver/issues/105>

Usage example:

```bash
# for gohttpserver
$ gohttpserver --prefix /foo --addr :8200 --xheaders
```

**Nginx settigns**

```
server {
  listen 80;
  server_name your-domain-name.com;

  location /foo {
    proxy_pass http://127.0.0.1:8200; # here need to change
    proxy_redirect off;
    proxy_set_header  Host    $host;
    proxy_set_header  X-Real-IP $remote_addr;
    proxy_set_header  X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header  X-Forwarded-Proto $scheme;

    client_max_body_size 0; # disable upload limit
  }
}
```

## FAQ
- [How to generate self signed certificate with openssl](http://stackoverflow.com/questions/10175812/how-to-create-a-self-signed-certificate-with-openssl)

### How the query is formated
The search query follows common format rules just like Google. Keywords are seperated with space(s), keywords with prefix `-` will be excluded in search results.

1. `hello world` means must contains `hello` and `world`
1. `hello -world` means must contains `hello` but not contains `world`

## Developer Guide
Depdencies are managed by [govendor](https://github.com/kardianos/govendor)

1. Build develop version. **assets** directory must exists

  ```sh
  $ go build
  $ ./gohttpserver
  ```
2. Build single binary release

  ```sh
  $ go build
  ```

Theme are defined in [assets/themes](assets/themes) directory. Now only two themes are available, "black" and "green".


## Reference Web sites

* Core lib Vue <https://vuejs.org.cn/>
* Icon from <http://www.easyicon.net/558394-file_explorer_icon.html>
* Code Highlight <https://craig.is/making/rainbows>
* Markdown Parser <https://github.com/showdownjs/showdown>
* Markdown CSS <https://github.com/sindresorhus/github-markdown-css>
* Upload support <http://www.dropzonejs.com/>
* ScrollUp <https://markgoodyear.com/2013/01/scrollup-jquery-plugin/>
* Clipboard <https://clipboardjs.com/>
* Underscore <http://underscorejs.org/>

**Go Libraries**

* [vfsgen](https://github.com/shurcooL/vfsgen) Not using now
* [go-bindata-assetfs](https://github.com/elazarl/go-bindata-assetfs) Not using now
* <http://www.gorillatoolkit.org/pkg/handlers>

## History
The old version is hosted at <https://github.com/codeskyblue/gohttp>

## LICENSE
This project is licensed under [MIT](LICENSE).
