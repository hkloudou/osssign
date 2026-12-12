# osssign

[![最新版本](https://img.shields.io/github/v/release/hkloudou/osssign?sort=semver&logo=github&color=2563eb)](https://github.com/hkloudou/osssign/releases/latest)
[![Go 版本](https://img.shields.io/github/go-mod/go-version/hkloudou/osssign?logo=go&logoColor=white&color=007D9C&label=Go)](https://github.com/hkloudou/osssign/blob/main/go.mod)
[![无外部依赖](https://img.shields.io/badge/dependencies-0-238636)](https://pkg.go.dev/github.com/hkloudou/osssign?tab=imports)
[![开放问题](https://img.shields.io/github/issues/hkloudou/osssign?color=238636)](https://github.com/hkloudou/osssign/issues)

`github.com/hkloudou/osssign` 生成阿里云 OSS 签名版本 4（`OSS4-HMAC-SHA256`）的 URL 预签名请求。

只依赖 Go 标准库，不依赖 Lake、Redis 或阿里云 SDK。签名在本地完成，程序可以自己上传，也可以把签名结果交给另一台设备上传。

## 安装

```bash
go get github.com/hkloudou/osssign
```

## 用法

### 1. 独立程序上传对象

下面的程序从环境变量 `OSS_REGION`、`OSS_BUCKET`、`OSS_ACCESS_KEY_ID` 和 `OSS_ACCESS_KEY_SECRET` 读取配置。使用 STS 临时凭证时再设置 `OSS_SECURITY_TOKEN`。示例向 `orders/receipt.json` 上传一份 JSON，遇到同名对象会拒绝覆盖。

```go
package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/hkloudou/osssign"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := upload(ctx); err != nil {
		log.Fatal(err)
	}
}

func upload(ctx context.Context) error {
	cfg := osssign.Config{
		Region:        os.Getenv("OSS_REGION"),
		AccessKey:     os.Getenv("OSS_ACCESS_KEY_ID"),
		SecretKey:     os.Getenv("OSS_ACCESS_KEY_SECRET"),
		SecurityToken: os.Getenv("OSS_SECURITY_TOKEN"),
	}
	body := []byte(`{"status":"paid"}`)

	signed, err := osssign.Sign(
		http.MethodPut, cfg, os.Getenv("OSS_BUCKET"), "orders/receipt.json",
		osssign.WithTTL(15*time.Minute),
		osssign.WithForbidOverwrite(),
		osssign.WithContentType("application/json"),
		osssign.WithBody(body),
		osssign.WithMeta("source", "billing"),
	)
	if err != nil {
		return err
	}

	req, err := signed.NewRequest(ctx, bytes.NewReader(body))
	if err != nil {
		return err
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		if e, ok := err.(*url.Error); ok {
			return e.Err // 不把带签名的 URL 写进日志
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OSS PUT failed: %s (request ID %s)", resp.Status, resp.Header.Get("x-oss-request-id"))
	}
	return nil
}
```

### 2. 服务端签发固定范围的上传 URL（流式或客户端侧已知摘要/长度）

当签名方手头没有完整字节切片、但已知文件大小或 MD5 时，可分别传入对应选项：

```go
signed, err := osssign.Sign(
	http.MethodPut, cfg, "my-bucket", key,
	osssign.WithForbidOverwrite(),
	osssign.WithContentType("application/octet-stream"),
	osssign.WithContentMD5(md5Base64), // 16 字节原始 MD5 的标准 Base64（可用 osssign.ContentMD5 计算）
	osssign.WithContentLength(size),   // 签入 x-oss-additional-headers=content-length
	osssign.WithMeta("source", "robot-a"),
)
// signed 可直接序列化为 JSON: {"url":"...","method":"PUT","headers":{...}}
```

只把 `Signed` 交给上传方，凭证配置 `Config` 留在签名方。上传方用 `signed.NewRequest(ctx, body)` 构造请求，或按 `signed.Method`、`signed.URL` 和 `signed.Headers` 发送。不要跟随重定向，只有 PUT 本身返回 200 才表示上传成功。

**除 `signed.Headers` 之外，不要再发送 `Content-Type`、`Content-MD5` 或任何 `x-oss-*` 请求头。** OSS V4 要求这些头一旦出现就必须参与签名，多发一个就会返回 403 `SignatureDoesNotMatch`。这也意味着上传方无法自行加上 `x-oss-object-acl` 之类的头。常见的坑是客户端自动补上 `Content-Type`：浏览器 `fetch` 会按 `Blob.type` 或字符串正文补，`curl --data-binary` 会补表单类型。上传方是这类客户端时，请用 `WithContentType` 把类型签进去，并让上传方按 `signed.Headers` 显式设置。

### 3. 用 `NewRequest` 发送正文

`NewRequest` 不读取正文。签入了长度（`WithContentLength` 或 `WithBody`）时，它按下面的规则处理 `body`：

| 传入的 `body` | 行为 |
| :--- | :--- |
| `nil`、`http.NoBody`、空的内存 Reader | 空正文。已签名长度不是 0 时直接报错。`PUT` 会带上 `Content-Length: 0` |
| `*bytes.Reader`、`*bytes.Buffer`、`*strings.Reader` | 长度已知。与已签名长度不符时 `NewRequest` 直接报错 |
| 文件、管道、`io.LimitReader` 等其他流 | 按已签名长度发送，并在发送过程中核对。已签名长度为 0 时直接报错，上传空对象请传 `nil` 或 `http.NoBody` |

发送过程中的核对是指：实际字节数比已签名长度多或少，或者源在读取中报告错误，请求都会在发完之前中止并返回错误。HTTP/1.1 和 HTTP/2 下 OSS 都收不到完整正文，不会留下被截断的对象。

文件的长度不在构造请求时检查。Linux 的 `/proc`、`/sys` 伪文件报告的大小与可读内容不符（前者恒为 0，后者常为 4096），用 `Seek` 或 `Stat().Size()` 探测都会把有内容的文件当成空正文，或把正确签名的上传判为长度不符。

没有签入长度时，`NewRequest` 把正文原样交给 `net/http`：内存 Reader 带 `Content-Length`，文件和其他流在 HTTP/1.1 下走 chunked，在 HTTP/2 下不带 `content-length`。需要明确的 `Content-Length` 时，请把长度签进去；不想签入长度时，也可以在拿到请求后自行设置 `req.ContentLength`。

## 签名范围与选项

### 各 HTTP 方法允许的选项

`Sign` 只接受 `PUT`、`GET`、`HEAD` 和 `DELETE`，其他方法直接报错。本库不签入 `?append`、`?uploads` 这类子资源查询参数，其他方法签出的 URL 在 OSS 上没有可用的操作。

✅ 表示 `Sign` 允许该组合，选项值仍须通过校验。❌ 表示 `Sign` 直接报错，不生成 URL。

| 选项 | PUT | GET | HEAD | DELETE |
| :--- | :---: | :---: | :---: | :---: |
| `WithBody(data)` | ✅ | ❌ | ❌ | ❌ |
| `WithContentLength(n)` | ✅ | ❌ | ❌ | ❌ |
| `WithContentMD5(b64)` | ✅ | ❌ | ❌ | ❌ |
| `WithContentType(ct)` | ✅ | ❌ | ❌ | ❌ |
| `WithForbidOverwrite()` | ✅ | ❌ | ❌ | ❌ |
| `WithMeta(k, v)` | ✅ | ❌ | ❌ | ❌ |
| `WithTTL(d)` | ✅ | ✅ | ✅ | ✅ |
| `WithInternal()` | ✅ | ✅ | ✅ | ✅ |
| `WithNow(t)` | ✅ | ✅ | ✅ | ✅ |

前六项是上传约束，只对 `PUT` 有意义。把它们签进 [GET](https://help.aliyun.com/zh/oss/developer-reference/getobject)、[HEAD](https://help.aliyun.com/zh/oss/developer-reference/headobject) 或 [DELETE](https://help.aliyun.com/zh/oss/developer-reference/deleteobject) 的 URL 有两个后果：请求方必须带上这些头，浏览器直接打开链接或普通的下载请求会返回 403；即使带上了，OSS 在下载和删除时也不会用它们校验任何东西。正文选项还有一层问题：即使传入 `WithBody(nil)` 或 `WithContentLength(0)`，Go 的 [HTTP 客户端](https://go.dev/src/net/http/transfer.go) 也不会为这些方法发送 `Content-Length: 0`，实际请求会缺少[签名要求的请求头](https://help.aliyun.com/zh/oss/developer-reference/add-signatures-to-urls)。用 `PUT` 上传空对象时仍可使用 `WithBody(nil)`。

正文选项之间不能互相矛盾，否则 `Sign` 报错，因为不存在能同时满足这些约束的正文：

- 重复指定时前后的值必须一致。例如 `WithBody([]byte("hello"))` 之后再传 `WithContentLength(100)` 会报错。
- 长度为 0 与“摘要是空正文的摘要”必须同时成立。例如 `WithContentLength(0)` 加上非空数据的 `WithContentMD5` 会报错。

### 选项与签名位置

| 选项 | 固化的请求约束 | OSS V4 签名位置 |
| :--- | :--- | :--- |
| `WithForbidOverwrite()` | `x-oss-forbid-overwrite: true`（禁止覆盖同名对象） | `CanonicalHeaders` 默认必签 |
| `WithContentType(ct)` | `Content-Type`（仅可打印 ASCII，首尾不能是空格） | `CanonicalHeaders` 默认必签 |
| `WithContentMD5(b64)` | `Content-MD5`（锁定请求体 128-bit MD5 的 Base64） | `CanonicalHeaders` 默认必签 |
| `WithContentLength(n)` | `Content-Length`（锁定请求头声明的字节数） | `CanonicalHeaders` + `x-oss-additional-headers=content-length` |
| `WithBody(data)` | 等价于同时指定 `WithContentMD5` + `WithContentLength` | 同上 |
| `WithMeta(k, v)`（可多个） | `x-oss-meta-{k}: {v}`（对象用户元数据，值仅可打印 ASCII，首尾不能是空格） | `CanonicalHeaders` 默认必签 |
| `WithTTL(d)` | `x-oss-expires`（默认 `DefaultTTL` 15 分钟，最短 1 秒，长期凭证最长 `MaxTTL` 7 天，STS 最长 `MaxSTSTTL` 12 小时，且受凭证过期时间限制） | `CanonicalQuery` |
| `WithInternal()` | 使用同地域内网域名 `{bucket}.oss-{region}-internal.aliyuncs.com` | `host` 不参与签名，公网/内网签名通用 |
| `WithNow(t)` | 指定签名基准时间 `x-oss-date`（默认 `time.Now()`） | `CanonicalQuery` + `StringToSign` |

## 已知边界

- **上传长度和内容校验。** OSS V4 预签名使用 `UNSIGNED-PAYLOAD`，正文内容不参与签名。只签入 `Content-Length` 时，OSS 只约束请求头声明的长度：如果上传方声明 100 字节而源数据有 120 字节，OSS 仍可能成功创建只含前 100 字节的对象。用 `NewRequest` 发送时本库会拦下这种情况（见上文），其他客户端不受这个保护。长度相同但内容不同的正文只有 MD5 能拦住，需要校验内容时请用 `WithBody`，或同时签入可信的完整正文 MD5 和长度。详见 [PutObject](https://help.aliyun.com/zh/oss/developer-reference/putobject)。
- **请求头取值。** `WithContentType` 和 `WithMeta` 的值只接受可打印 ASCII，首尾不能是空格。浏览器的 `fetch` 和 `XMLHttpRequest` 拒绝发送非 ASCII 的请求头，首尾空格会在传输中被剥掉，使存下的值与传入的值不一致。需要保存中文等字符时，请先自行编码（如 URL 编码），读取后再解码。单个对象的用户元数据总大小[不能超过 8 KB](https://help.aliyun.com/zh/oss/developer-reference/putobject)，`Sign` 不累计检查这个上限。
- **对象键中的 `.` 和 `..`。** 对象键不能含有恰好是 `.` 或 `..` 的路径段（如 `./a.dat`、`a/../b.dat`），`Sign` 会报错。浏览器、Node.js、未加 `--path-as-is` 的 curl 和多数代理会按 [RFC 3986](https://datatracker.ietf.org/doc/html/rfc3986#section-5.2.4) 折叠这类路径，到达 OSS 的路径与签名不符。`.hidden`、`a..b` 这类名称不受影响。
- **版本控制与 `x-oss-forbid-overwrite`**：在开启或暂停过版本控制的 bucket 上，OSS 会忽略 `x-oss-forbid-overwrite`。需要“只写一次”语义的 bucket 应保持未开启版本控制状态。
- **地域默认域名**：URL 由 `Region` 与 `Bucket` 直接拼出（`{bucket}.oss-{region}.aliyuncs.com` 或内网 `-internal`），不接受自定义 endpoint。2025-03-20 之后新开通 OSS 账号在中国内地地域若被限制公网默认域名访问，可在同地域内网配合 `WithInternal()` 使用。
