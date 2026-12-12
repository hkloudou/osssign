# osssign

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

只把 `Signed` 交给上传方，凭证配置 `Config` 留在签名方。上传方用 `signed.NewRequest(ctx, body)` 构造请求，或按 `signed.Method`、`signed.URL` 和 `signed.Headers` 发送。上传空对象时传 `nil` 或 `http.NoBody`。不要跟随重定向，只有 PUT 本身返回 200 才表示上传成功。

## 签名范围与选项

| 选项 | 固化的请求约束 | OSS V4 签名位置 |
| :--- | :--- | :--- |
| `WithForbidOverwrite()` | `x-oss-forbid-overwrite: true`（禁止覆盖同名对象） | `CanonicalHeaders` 默认必签 |
| `WithContentType(ct)` | `Content-Type` | `CanonicalHeaders` 默认必签 |
| `WithContentMD5(b64)` | `Content-MD5`（锁定请求体 128-bit MD5 的 Base64） | `CanonicalHeaders` 默认必签 |
| `WithContentLength(n)` | `Content-Length`（锁定精确字节长度） | `CanonicalHeaders` + `x-oss-additional-headers=content-length` |
| `WithBody(data)` | 等价于同时指定 `WithContentMD5` + `WithContentLength` | 同上 |
| `WithMeta(k, v)`（可多个） | `x-oss-meta-{k}: {v}`（对象用户元数据） | `CanonicalHeaders` 默认必签 |
| `WithTTL(d)` | `x-oss-expires`（默认 15 分钟，最短 1 秒，长期凭证最长 7 天，STS 最长 12 小时，且受凭证过期时间限制） | `CanonicalQuery` |
| `WithInternal()` | 使用同地域内网域名 `{bucket}.oss-{region}-internal.aliyuncs.com` | `host` 不参与签名，公网/内网签名通用 |
| `WithNow(t)` | 指定签名基准时间 `x-oss-date`（默认 `time.Now()`） | `CanonicalQuery` + `StringToSign` |

## 已知边界

- **OSS V4 的 `UNSIGNED-PAYLOAD`**：阿里云 OSS V4 目前要求 `CanonicalRequest` 末行的 `HashedPayload` 固定为 `UNSIGNED-PAYLOAD`；固定请求体通过签入 `Content-MD5` 与 `Content-Length` 实现——改头或漏头会触发 `403 SignatureDoesNotMatch`，改内容会触发 `400 BadDigest`。
- **版本控制与 `x-oss-forbid-overwrite`**：在开启或暂停过版本控制的 bucket 上，OSS 会忽略 `x-oss-forbid-overwrite`。需要“只写一次”语义的 bucket 应保持未开启版本控制状态。
- **地域默认域名**：URL 由 `Region` 与 `Bucket` 直接拼出（`{bucket}.oss-{region}.aliyuncs.com` 或内网 `-internal`），不接受自定义 endpoint。2025-03-20 之后新开通 OSS 账号在中国内地地域若被限制公网默认域名访问，可在同地域内网配合 `WithInternal()` 使用。
