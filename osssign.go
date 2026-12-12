// Package osssign 生成阿里云 OSS 签名版本 4（OSS4-HMAC-SHA256）的预签名请求。
//
// 它只依赖 Go 标准库，不发起网络请求。调用 Sign 给出一个带签名的 URL，以及发请求
// 时必须原样携带的请求头集合：所有显式指定的约束（禁止覆盖、Content-Type、
// Content-MD5、Content-Length、x-oss-meta-* 用户元数据）都被固化进签名里，缺一
// 不可，也无法在请求时篡改。反过来，请求方也不能再附加任何 Content-Type、
// Content-MD5 或 x-oss-* 请求头：OSS V4 要求这些头一旦出现就必须参与签名。
//
//	signed, err := osssign.Sign(http.MethodPut, cfg, "my-bucket", "orders/1.dat",
//	    osssign.WithForbidOverwrite(),
//	    osssign.WithContentType("application/json"),
//	    osssign.WithBody(body),
//	    osssign.WithMeta("path", "/profile"),
//	    osssign.WithMeta("merge-type", "2"),
//	)
package osssign

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultTTL 是未传 WithTTL 时预签名 URL 的默认有效期。
	DefaultTTL = 15 * time.Minute

	// MaxTTL 是使用长期凭证时 OSS V4 预签名 URL 允许的最长有效期。
	MaxTTL = 7 * 24 * time.Hour

	// MaxSTSTTL 是使用 STS 临时凭证时预签名 URL 允许的最长有效期。
	MaxSTSTTL = 12 * time.Hour

	metaPrefix = "x-oss-meta-"

	// emptyMD5 是空正文的 Content-MD5，即 ContentMD5(nil)。
	emptyMD5 = "1B2M2Y8AsgTpgAmY7PhCfg=="
)

var (
	regionRegex   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	bucketRegex   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	metaNameRegex = regexp.MustCompile(`^[a-z0-9-]+$`)
)

// Config 是签名所需的地域与访问凭证。
//
// Region 是 OSS 的地域 ID，如 "cn-hangzhou" 或 "ap-southeast-1"（不带 "oss-" 前缀）：
// 请求针对它签名，URL 的默认主机也由它导出（{bucket}.oss-{region}.aliyuncs.com）。
// SecurityToken 仅在使用 STS 临时凭证时填写。
type Config struct {
	Region        string `json:"region"`
	AccessKey     string `json:"accessKey"`
	SecretKey     string `json:"secretKey"`
	SecurityToken string `json:"securityToken,omitempty"`
}

// Signed 是 Sign 生成的预签名请求。
//
// 调用方使用 Method 请求 URL，并原样发送 Headers 中的每个请求头，此外不得再发送
// Content-Type、Content-MD5 或任何 x-oss-* 请求头。若签名时通过 WithContentLength
// 或 WithBody 锁定了长度，Headers 中会包含 "Content-Length"；在 Go 中可直接用
// NewRequest 构造 *http.Request。
type Signed struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
}

// NewRequest 根据签名结果构造一个可直接交给 http.Client.Do 的 *http.Request。
// 本方法不读取 body。签入了长度时：
//
//   - nil、http.NoBody 和内存 Reader（*bytes.Reader、*bytes.Buffer、*strings.Reader）的
//     长度是确定的，与已签名长度不符时直接返回错误。
//   - 文件、管道等其他流按已签名长度发送，并在发送过程中核对：实际字节数更多或更少，
//     请求都会在发完之前中止，HTTP/1.1 与 HTTP/2 下服务端都收不到完整正文。
//   - 已签名长度为 0 时只接受 nil、http.NoBody 或空的内存 Reader。
//
// 没有签入长度时正文原样交给 net/http：文件和其他流在 HTTP/1.1 下走 chunked，在
// HTTP/2 下不带 content-length。需要明确的 Content-Length 时请用 WithContentLength
// 或 WithBody 把长度签进去。
func (s Signed) NewRequest(ctx context.Context, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, s.Method, s.URL, body)
	if err != nil {
		return nil, err
	}
	// 找出已签名的长度，-1 表示没有签入。头名称不区分大小写：Signed 经 JSON 转给另一个
	// 服务后，键名可能被网关改成小写的 "content-length"。按固定写法查找会漏掉它，于是
	// 不设置 req.ContentLength；而 net/http 发请求时只看 req.ContentLength，不看
	// req.Header 里的 Content-Length，结果是已签名的头没有发出，OSS 返回 403。
	//
	// 同一个头不能以不同的大小写出现两次。Sign 生成的 Headers 不会这样，但 Signed 可能
	// 来自外部的 JSON：同时带有 "Content-Length" 和 "content-length" 时，map 的遍历顺序
	// 是随机的，最终采用哪个值每次运行都可能不同。
	signed := int64(-1)
	for k, v := range s.Headers {
		if _, dup := req.Header[http.CanonicalHeaderKey(k)]; dup {
			return nil, fmt.Errorf("osssign: header %q appears more than once", k)
		}
		req.Header.Set(k, v)
		if strings.EqualFold(k, "Content-Length") {
			signed, err = strconv.ParseInt(v, 10, 64)
			if err != nil || signed < 0 || strconv.FormatInt(signed, 10) != v {
				return nil, fmt.Errorf("osssign: invalid signed Content-Length %q", v)
			}
		}
	}
	if signed < 0 {
		return req, nil
	}

	// http.NewRequestWithContext 只认识三种内存 Reader，其余的 body 一律把 ContentLength
	// 留为 0。Body 非空而 ContentLength 为 0，就是 net/http 所说的“长度未知”：HTTP/1.1
	// 改走 chunked，HTTP/2 不带 content-length，已签名的 Content-Length 都发不出去。
	//
	// 这里不用 Seek 去探测 *os.File 的长度。曾经这样做过，想让文件的长度不符在构造请求
	// 时就报错，结果证明偏移量不是可靠的字节数。Linux 的伪文件与普通文件有相同的文件
	// 模式，Seek(0, io.SeekEnd) 却不反映可读长度：
	//
	//   - /proc/self/cmdline 报告 0，实际有内容。把它当作空正文会静默上传一个空对象。
	//   - /sys/devices/system/cpu/online 报告 4096，实际只有 4 字节。按正确的 4 字节签名
	//     反而会被判为长度不符而拒绝。
	//
	// 换成 Stat().Size() 也一样不可靠：它对这两个文件同样报告 0 和 4096，而且
	// Mode().IsRegular() 都返回 true，无法据此把伪文件排除在外。内核为这类文件填的
	// 大小只是占位值，内容要到读取时才生成。
	//
	// 两种情况都无法在不读取的前提下与普通文件区分。所以文件和管道一样按未知长度处理，
	// 以签名为准，由 exactReader 在发送时核对。长度不符仍然会被拦下，只是报错的时机从
	// 构造请求推迟到了发送；net/http 自己也不探测 *os.File 的长度。
	unknown := req.Body != nil && req.Body != http.NoBody && req.ContentLength == 0
	switch {
	case unknown && signed == 0:
		// 签的是空正文，传入的却是长度未知的流。要确认它是空的只能去读，所以直接拒绝。
		return nil, errors.New("osssign: signed length is zero; pass nil or http.NoBody for an empty upload")
	case unknown:
		req.Body = &exactReader{ReadCloser: req.Body, left: signed}
		req.ContentLength = signed
	case req.ContentLength != signed:
		// nil、http.NoBody 和内存 Reader 的长度是确定的：发出去必然失败，在这里报错最清楚。
		return nil, fmt.Errorf("osssign: body length %d does not match signed length %d", req.ContentLength, signed)
	}
	return req, nil
}

// exactReader 只交出恰好 left 字节，源更长或更短都报错，让请求在发完之前中止。
//
// 只设置 req.ContentLength 而不包这一层时，net/http 在两种协议下的表现不同，
// 以下是用“声明 5 字节”的请求实测的结果：
//
//	源比声明长（实际 10 字节）
//	  HTTP/1.1  先把前 5 字节作为完整正文发出，服务端收到一个合法请求并可能已经
//	            写入对象；之后 net/http 把源里剩下的数据全部读完丢弃，才向调用方
//	            报错 "ContentLength=5 with Body length 10"。
//	  HTTP/2    读满时预读 1 字节，发现还有数据就在结束流之前取消，服务端收不到
//	            完整正文。
//	源比声明短（实际 3 字节）
//	  HTTP/1.1  连接中断，调用方得到错误。
//	  HTTP/2    调用方得不到任何错误，结果完全取决于服务端如何处理长度不符的流。
//
// 第一种情况的后果最重：OSS 上已经有了对象（只签长度时是被截断的前缀），调用方却
// 以为上传失败；签了 WithForbidOverwrite 时，重试只会一直得到 409。源很大或是不会
// 结束的管道时，HTTP/1.1 还会阻塞到读完为止。
//
// 所以这里统一成 HTTP/2 对“更长”的做法，并补上它对“更短”缺的那一半：
//
//   - 读满 left 字节时先预读 1 字节确认源已结束。源更长就返回错误，并扣下刚读到的
//     最后一段不交出去，服务端收到的正文不完整，不会写入对象。
//   - 源在交出最后一段的同时报告错误时，同样扣下最后一段。
//   - 源在读满之前结束时把 io.EOF 换成明确的错误，HTTP/2 下也会取消流。
//
// 预读会一直等到源给出数据或结束。这与 net/http 自身的行为相同（HTTP/2 同样预读，
// HTTP/1.1 会读完剩余数据），没有引入新的阻塞。OSS 的 URL 都是 https，本来就用不上
// *os.File 的 sendfile，多包一层没有性能损失。
type exactReader struct {
	io.ReadCloser
	left int64
}

func (e *exactReader) Read(p []byte) (int, error) {
	if e.left == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > e.left {
		p = p[:e.left]
	}
	n, err := e.ReadCloser.Read(p)
	e.left -= int64(n)
	if e.left > 0 {
		if err == io.EOF {
			err = fmt.Errorf("osssign: body ended %d bytes short of the signed length", e.left)
		}
		return n, err
	}

	// 读满了。只有确认源在这里正常结束，才能把最后一段交出去：net/http 发送正文用的
	// io.Copy 先写出读到的字节，再看错误，所以只要返回 n > 0，这些字节就已经在去往
	// 服务端的路上，随后的错误拦不住一个已经完整的正文。
	//
	// 源的最后一次 Read 有三种合法的返回，都必须落到下面的判断里：
	//
	//   - (n, nil)：还不知道源是否结束，预读 1 字节。io.ReadFull 会重试合法的 (0, nil)
	//     读取，直到读到数据或源报告结束。读到数据说明源比签名长度长。
	//   - (n, io.EOF)：源正好在这里结束。
	//   - (n, 其他错误)：源在交出最后一块的同时报告失败，带尾部校验的解密或解压流
	//     就是这样。最初只处理了前两种，这一种被原样返回，HTTP/1.1 下服务端照样
	//     收到完整正文并可能写入对象，调用方却得到错误。
	if err == nil {
		var extra [1]byte
		if _, err = io.ReadFull(e.ReadCloser, extra[:]); err == nil {
			return 0, errors.New("osssign: body is longer than the signed length")
		}
	}
	if err != io.EOF {
		return 0, err
	}
	return n, io.EOF
}

// Option 配置一次签名的附加约束。
type Option func(*options)

type options struct {
	ttl             time.Duration
	now             time.Time
	internal        bool
	forbidOverwrite bool
	contentType     string
	hasContentType  bool
	contentMD5      string
	hasContentMD5   bool
	contentLength   int64
	hasContentLen   bool
	meta            map[string]string
	err             error
}

func (o *options) failf(format string, args ...any) {
	if o.err == nil {
		o.err = fmt.Errorf(format, args...)
	}
}

// setLength 与 setMD5 拒绝前后不一致的重复指定。
//
// 此前是后传入的选项静默覆盖前一个，而 WithBody 同时写入长度和摘要，于是会出现只被
// 覆盖一半的组合：WithBody([]byte("hello")) 之后再传 WithContentLength(100)，签出的是
// “hello 的 MD5 加长度 100”。这样的 URL 能签出来，却不存在能同时通过两项校验的正文，
// 任何上传都会失败，而且要到上传时才发现。重复指定相同的值不算冲突。
func (o *options) setLength(n int64) {
	if o.hasContentLen && o.contentLength != n {
		o.failf("osssign: conflicting content lengths %d and %d", o.contentLength, n)
		return
	}
	o.contentLength, o.hasContentLen = n, true
}

func (o *options) setMD5(md5Base64 string) {
	if o.hasContentMD5 && o.contentMD5 != md5Base64 {
		o.failf("osssign: conflicting Content-MD5 values %q and %q", o.contentMD5, md5Base64)
		return
	}
	o.contentMD5, o.hasContentMD5 = md5Base64, true
}

// WithTTL 设置签名 URL 的有效期（默认 15 分钟）。OSS V4 按整秒计，
// 长期凭证允许 1 秒到 7 天，STS 临时凭证最多 12 小时。凭证过期后签名也会失效。
func WithTTL(d time.Duration) Option {
	return func(o *options) {
		if d < time.Second || d > MaxTTL {
			o.failf("osssign: ttl must be between 1s and 7d, got %v", d)
			return
		}
		o.ttl = d
	}
}

// WithContentLength 把 Content-Length 签进 URL（通过 x-oss-additional-headers=content-length）。
// 它约束请求头中声明的长度。若源数据更长，OSS 仍可能只保存声明长度的前缀。
// 需要校验内容时，请同时签入预期的 Content-MD5。与此前指定的长度不同时返回错误。
func WithContentLength(n int64) Option {
	return func(o *options) {
		if n < 0 {
			o.failf("osssign: content length must be >= 0, got %d", n)
			return
		}
		o.setLength(n)
	}
}

// ContentMD5 计算 data 的 128 位 MD5 并返回标准 Base64 编码（24 字符），可直接传给
// WithContentMD5。
func ContentMD5(data []byte) string {
	sum := md5.Sum(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// WithContentMD5 把 Content-MD5 签进 URL，用来锁定固定的请求体摘要。
// md5Base64 必须是 16 字节原始 MD5 的标准 Base64 编码（如 ContentMD5(body) 的返回值），
// 而不是 32 位十六进制字符串。上传时请求头不匹配返回 403 SignatureDoesNotMatch，
// 实际 body 摘要不匹配返回 400 BadDigest。与此前指定的摘要不同时返回错误。
func WithContentMD5(md5Base64 string) Option {
	return func(o *options) {
		raw, err := base64.StdEncoding.DecodeString(md5Base64)
		if err != nil || len(raw) != md5.Size || base64.StdEncoding.EncodeToString(raw) != md5Base64 {
			o.failf("osssign: Content-MD5 %q must be canonical standard base64 of a 16-byte MD5 digest", md5Base64)
			return
		}
		o.setMD5(md5Base64)
	}
}

// WithBody 同时锁定固定请求体的摘要与字节长度，等价于组合使用
// WithContentMD5(ContentMD5(data)) 与 WithContentLength(int64(len(data)))。
// 摘要在调用 WithBody 时就已算好，之后修改 data 不影响签名。
func WithBody(data []byte) Option {
	// 此前摘要在 Sign 执行选项时才计算。调用方若先构造选项再修改 data，签进去的是
	// 修改后的内容；复用同一个选项则每次签名都重算一遍 MD5，并发复用时还会与对 data
	// 的写入形成数据竞争。
	sum, n := ContentMD5(data), int64(len(data))
	return func(o *options) {
		o.setMD5(sum)
		o.setLength(n)
	}
}

// WithContentType 把 Content-Type 签进 URL。取值仅允许可打印 ASCII，首尾不能是空格。
func WithContentType(contentType string) Option {
	return func(o *options) {
		if contentType == "" || !validHeaderValue(contentType) {
			o.failf("osssign: invalid Content-Type %q", contentType)
			return
		}
		o.contentType = contentType
		o.hasContentType = true
	}
}

// WithForbidOverwrite 把 x-oss-forbid-overwrite=true 签进 URL，使预签名 PUT 只能创建
// 新对象而不能覆盖同名对象（在未开启过版本控制的 bucket 上重复上传会返回 409 FileAlreadyExists）。
func WithForbidOverwrite() Option {
	return func(o *options) {
		o.forbidOverwrite = true
	}
}

// WithMeta 把一项用户元数据（x-oss-meta-{key}: {value}）签进 URL。可多次传入以绑定多项；
// 同名键（不区分大小写）以最后一次传入为准。key 是不带 "x-oss-meta-" 前缀的元数据名，
// 仅允许字母、数字和 "-"（签名时统一转为小写）。value 仅允许可打印 ASCII，首尾不能是
// 空格；其他字符请先自行编码（如 URL 编码）：浏览器拒绝发送非 ASCII 的请求头，首尾
// 空格则会在传输中被剥掉，存下的值与传入的值不一致。
func WithMeta(key, value string) Option {
	return func(o *options) {
		k := strings.ToLower(key)
		if strings.HasPrefix(k, metaPrefix) {
			o.failf("osssign: meta key %q must not include %q prefix", key, metaPrefix)
			return
		}
		if !metaNameRegex.MatchString(k) {
			o.failf("osssign: meta key %q must match [a-z0-9-]+", key)
			return
		}
		if !validHeaderValue(value) {
			o.failf("osssign: meta %q value must be printable ASCII without leading or trailing spaces", key)
			return
		}
		if o.meta == nil {
			o.meta = make(map[string]string)
		}
		o.meta[k] = value
	}
}

// WithInternal 让返回的 URL 指向 OSS 同地域内网主机（{bucket}.oss-{region}-internal.aliyuncs.com），
// 供同地域 ECS / 函数计算直连使用。由于 host 不在签名范围内，签名算法本身与公网 URL 完全相同。
func WithInternal() Option {
	return func(o *options) {
		o.internal = true
	}
}

// WithNow 指定签名起始时刻（x-oss-date）；不传或传零值时使用 time.Now()。
func WithNow(t time.Time) Option {
	return func(o *options) {
		o.now = t
	}
}

// Sign 生成针对 bucket 内对象 key 的 OSS V4 预签名请求。
//
// method 只能是 PUT、GET、HEAD 或 DELETE。上传约束（WithBody、WithContentLength、
// WithContentMD5、WithContentType、WithForbidOverwrite、WithMeta）只对 PUT 有意义，
// 用于其他方法时返回错误：它们会变成下载或删除时必须携带却不起作用的请求头。
// key 不能含有 "." 或 ".." 路径段，多数 HTTP 客户端会折叠这类路径而使签名失效。
func Sign(method string, cfg Config, bucket, key string, opts ...Option) (Signed, error) {
	// 方法用白名单。此前接受任意大写方法，只单独拒绝 GET、HEAD、DELETE 携带正文选项，
	// 留下两个问题：
	//
	//   - net/http 只为 POST、PUT、PATCH 发送 Content-Length: 0（HTTP/1.1 见 transfer.go
	//     的 shouldSendContentLength，HTTP/2 规则相同）。OPTIONS 或任何自定义方法加上
	//     WithContentLength(0) 都能签名成功，实际请求却不带这个已签名的头，必然 403，
	//     与当初 GET 的问题是同一个。
	//   - 本库不签入 ?append、?uploads、?acl 这类子资源查询参数，这四个方法之外签出的
	//     URL 在 OSS 上没有对应的操作；拼错的方法名（如 "DELET"）也应该在这里拦下。
	switch method {
	case http.MethodPut, http.MethodGet, http.MethodHead, http.MethodDelete:
	default:
		return Signed{}, fmt.Errorf("osssign: unsupported HTTP method %q (want PUT, GET, HEAD or DELETE)", method)
	}
	if !regionRegex.MatchString(cfg.Region) || strings.HasPrefix(cfg.Region, "oss-") {
		return Signed{}, fmt.Errorf("osssign: invalid region %q (want region id like \"cn-hangzhou\" without \"oss-\")", cfg.Region)
	}
	if cfg.AccessKey == "" || strings.ContainsRune(cfg.AccessKey, '/') || !validHeaderValue(cfg.AccessKey) {
		return Signed{}, errors.New("osssign: invalid accessKey")
	}
	if cfg.SecretKey == "" {
		return Signed{}, errors.New("osssign: empty secretKey")
	}
	if !validHeaderValue(cfg.SecurityToken) {
		return Signed{}, errors.New("osssign: securityToken must be printable ASCII")
	}
	if !bucketRegex.MatchString(bucket) {
		return Signed{}, fmt.Errorf("osssign: invalid bucket %q", bucket)
	}
	if len(key) == 0 || len(key) > 1023 || !utf8.ValidString(key) || key[0] == '/' || key[0] == '\\' {
		return Signed{}, errors.New("osssign: key must be 1 to 1023 UTF-8 bytes and must not start with a slash or backslash")
	}
	// 签名与官方 SDK 一样按 key 的原样计算，Go 的 HTTP 客户端也会原样发送
	// "/a/../b.dat"。但浏览器、Node.js、未加 --path-as-is 的 curl 和多数代理会按
	// RFC 3986 5.2.4 把它折叠成 "/b.dat" 再发出，到达 OSS 的路径与签名不符，返回 403。
	// 这样的 URL 只在 Go 里能用，交给别的客户端就失效，所以直接拒绝。只拦恰好是
	// "." 或 ".." 的路径段，".hidden"、"a..b" 不会被折叠，不受影响。
	for segment := range strings.SplitSeq(key, "/") {
		if segment == "." || segment == ".." {
			return Signed{}, errors.New(`osssign: key must not contain "." or ".." path segments`)
		}
	}

	o := options{ttl: DefaultTTL}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.err != nil {
		return Signed{}, o.err
	}
	// 长度和摘要分别指定时，setLength 和 setMD5 各自只被调用一次，发现不了两者之间的
	// 矛盾。空正文的 MD5 是唯一确定的，所以“长度为 0”与“摘要是空正文的摘要”必须同时
	// 成立或同时不成立，否则签出的 URL 不存在能通过校验的正文。长度大于 0 时两者是否
	// 相符只有拿到正文才知道，这里无法检查。
	if o.hasContentLen && o.hasContentMD5 && (o.contentLength == 0) != (o.contentMD5 == emptyMD5) {
		return Signed{}, fmt.Errorf("osssign: content length %d contradicts Content-MD5 %q", o.contentLength, o.contentMD5)
	}
	// 上传约束只能签进 PUT。它们在 OSS V4 中都参与签名，签进 GET、HEAD 或 DELETE 后：
	//
	//   - 请求方必须原样带上这些头。浏览器直接打开链接、http.Get 这类普通下载不会带，
	//     返回 403。
	//   - 即使带上，OSS 在下载和删除时也不用它们校验任何东西，例如 DELETE 加
	//     WithForbidOverwrite 并不提供任何保护。
	//   - 正文选项还发不出去：net/http 不为这些方法发送 Content-Length: 0，所以
	//     WithBody(nil) 和 WithContentLength(0) 也一并拒绝。
	//
	// 调用方复用同一组选项给不同方法签名时最容易踩到，所以报错而不是静默忽略。
	upload := o.hasContentLen || o.hasContentMD5 || o.hasContentType || o.forbidOverwrite || len(o.meta) > 0
	if method != http.MethodPut && upload {
		return Signed{}, fmt.Errorf("osssign: %s does not support WithBody, WithContentLength, WithContentMD5, WithContentType, WithForbidOverwrite or WithMeta", method)
	}
	if cfg.SecurityToken != "" && o.ttl > MaxSTSTTL {
		return Signed{}, errors.New("osssign: ttl must not exceed 12h with STS credentials")
	}
	now := o.now
	if now.IsZero() {
		now = time.Now()
	}

	headers := make(map[string]string)
	var additional []string
	if o.forbidOverwrite {
		headers["x-oss-forbid-overwrite"] = "true"
	}
	if o.hasContentType {
		headers["Content-Type"] = o.contentType
	}
	if o.hasContentMD5 {
		headers["Content-MD5"] = o.contentMD5
	}
	if o.hasContentLen {
		headers["Content-Length"] = strconv.FormatInt(o.contentLength, 10)
		additional = append(additional, "content-length")
	}
	for k, v := range o.meta {
		headers[metaPrefix+k] = v
	}

	path := escapePath(key)
	host := "oss-" + cfg.Region + ".aliyuncs.com"
	if o.internal {
		host = "oss-" + cfg.Region + "-internal.aliyuncs.com"
	}
	return Signed{
		URL:     "https://" + bucket + "." + host + "/" + path + "?" + signQuery(method, bucket, path, cfg, headers, additional, o.ttl, now),
		Method:  method,
		Headers: headers,
	}, nil
}

// signQuery 返回带签名的 URL 查询串。path 是 escapePath 编码后的对象键。
//
// 在 OSS V4 中，Content-Type、Content-MD5 与所有 x-oss-* 请求头一旦存在即默认参与
// 签名；其他要固化的请求头（如 Content-Length）还须同时列入 x-oss-additional-headers
// 查询参数与 CanonicalRequest 的 AdditionalHeaders 行。HashedPayload 在 OSS V4 URL
// 签名中固定为 UNSIGNED-PAYLOAD。
//
// # 对照的官方实现
//
// 签名算法逐步对照阿里云官方 Go SDK github.com/aliyun/alibabacloud-oss-go-sdk-v2
// v1.6.2 的 oss/signer/v4.go。该文件各步骤的行号与本库的对应位置如下：
//
//	v4.go 行号  SDK 中的内容                          本库
//	19-27       日期格式、算法名、UNSIGNED-PAYLOAD    signQuery 中的字面量
//	29-40       noEscape：不做编码的字符集            percentEncode
//	50-61       escapePath                            percentEncode
//	63-70       isDefaultSignedHeader                 isDefaultSignedHeader
//	72-85       getCommonAdditionalHeaders            signQuery 的 addList
//	90-107      calcStringToSign                      signQuery 的 toSign
//	109-209     calcCanonicalRequest                  signQuery 的 canonical
//	  121-129     CanonicalURI
//	  131-157     CanonicalQuery
//	  159-185     CanonicalHeaders
//	  187-193     AdditionalHeaders、HashedPayload
//	211-213     buildScope                            signQuery 的 scope
//	215-241     calcSignature                         signQuery 末尾的 HMAC 循环
//	302-358     authQuery：URL 预签名的入口           Sign、signQuery
//
// 输入校验对照 oss/validation.go（12-19 地域，34-54 bucket，70-84 方法），7 天的有效期
// 上限对照 oss/client_presign.go:159。
//
// # 写法与 SDK 不同、结果相同的地方
//
//   - 百分号编码。逻辑与 SDK 相同，都是逐字节的单趟循环；只是 "%XX" 用十六进制表
//     拼出，而不是 fmt.Fprintf。输出由 TestEscapeMatchesSDK 对照 SDK 的原实现验证。
//   - CanonicalQuery。SDK 把参数放进 url.Values，Encode 之后再按 "&" 拆开、按参数名
//     排序重拼（131-157）；这里参数固定为六个，直接按参数名顺序写一次。SDK 对空值
//     省略 "="，这里没有空值的参数。
//   - URL 中参数的顺序。SDK 加上签名后把整个查询串重新 Encode（354-355），
//     x-oss-signature 排在 x-oss-signature-version 之前；这里把签名追加在末尾。
//     服务端按参数名取值，顺序不影响验签。
//   - 附加签名头。SDK 只保留请求里确实带了的那些（79 行）；Sign 列出 content-length
//     时一定同时生成了 Content-Length，所以这里不再检查。
//   - 请求头的值。SDK 把同名的多个值用 "," 连接（176-183）；Signed.Headers 每个头
//     只有一个值。
//   - HashedPayload。SDK 允许用 x-oss-content-sha256 覆盖（190-193），URL 预签名时
//     不设置这个头；这里固定为 UNSIGNED-PAYLOAD。
//   - 有效期。SDK 用过期时刻减去当前时刻得到秒数（316 行）；这里直接取 ttl 的整秒数。
//
// # 有意比 SDK 更严格的地方
//
// SDK 是通用客户端，这里只签四种对象操作，所以拒绝了一些 SDK 接受的输入。每一条的
// 原因写在对应的代码旁：方法白名单与上传约束只允许 PUT（见 Sign），对象键的长度、
// 开头字符和 "."、".." 路径段（见 Sign），请求头取值限制为可打印 ASCII（见
// validHeaderValue），正文选项之间的矛盾（见 setLength 和 Sign），STS 凭证的 12 小时
// 上限（见 MaxSTSTTL）。
func signQuery(method, bucket, path string, cfg Config, headers map[string]string, additional []string, ttl time.Duration, now time.Time) string {
	now = now.UTC()
	day := now.Format("20060102")
	date := now.Format("20060102T150405Z")
	scope := day + "/" + cfg.Region + "/oss/aliyun_v4_request"

	var addList []string
	for _, h := range additional {
		if low := strings.ToLower(h); !isDefaultSignedHeader(low) && !slices.Contains(addList, low) {
			addList = append(addList, low)
		}
	}
	slices.Sort(addList)
	addJoined := strings.Join(addList, ";")

	// 被签名的请求头按小写名称排序（而不是按 "name:value" 整行排序，否则
	// "x-oss-meta-a-b:..." 会因 '-' < ':' 排到 "x-oss-meta-a:..." 前面）。
	values := make(map[string]string, len(headers))
	names := make([]string, 0, len(headers))
	// 取值用 strings.TrimSpace，与官方 SDK 一致。它会去掉 Unicode 空白，而 HTTP 传输
	// 只去掉首尾的 ASCII 空格和制表符。Sign 用 validHeaderValue 保证自己传进来的值
	// 首尾没有任何空白，裁剪前后相同，不存在“签的值”与“发的值”不一致的问题。
	for k, v := range headers {
		if low := strings.ToLower(k); isDefaultSignedHeader(low) || slices.Contains(addList, low) {
			values[low] = strings.TrimSpace(v)
			names = append(names, low)
		}
	}
	slices.Sort(names)
	var signedHeaders strings.Builder
	for _, name := range names {
		signedHeaders.WriteString(name)
		signedHeaders.WriteByte(':')
		signedHeaders.WriteString(values[name])
		signedHeaders.WriteByte('\n')
	}

	// CanonicalQuery 要求参数按名称排序并做百分号编码。参数只有下面固定的六个，直接按
	// 排好的顺序写出，写出来的串既是 CanonicalQuery，也是 URL 的查询串（签名追加在
	// 末尾，查询参数的先后不影响请求）。
	//
	// 此前是先放进 url.Values，签名时逐个编码、拼成 "k=v" 再排序，返回后又用
	// Values.Encode 重新排序和编码一遍来生成 URL。除了每次签名多做一遍编码和几十次
	// 分配，对 "k=v" 整串排序还有隐患：一个参数名是另一个的前缀时，'=' 与后续字符的
	// 大小关系会让顺序与按名称排序不同。现有参数没有这种情况；以后新增参数时，请按
	// 名称顺序插入到下面对应的位置。
	//
	// x-oss-date 和 x-oss-expires 只含字母和数字，不需要编码。
	var query strings.Builder
	if addJoined != "" {
		query.WriteString("x-oss-additional-headers=" + escape(addJoined) + "&")
	}
	query.WriteString("x-oss-credential=" + escape(cfg.AccessKey+"/"+scope))
	query.WriteString("&x-oss-date=" + date)
	query.WriteString("&x-oss-expires=" + strconv.FormatInt(int64(ttl/time.Second), 10))
	if cfg.SecurityToken != "" {
		query.WriteString("&x-oss-security-token=" + escape(cfg.SecurityToken))
	}
	query.WriteString("&x-oss-signature-version=OSS4-HMAC-SHA256")

	canonical := method + "\n" +
		"/" + bucket + "/" + path + "\n" +
		query.String() + "\n" +
		signedHeaders.String() + "\n" +
		addJoined + "\n" +
		"UNSIGNED-PAYLOAD"
	hashed := sha256.Sum256([]byte(canonical))
	toSign := "OSS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hex.EncodeToString(hashed[:])

	mac := []byte("aliyun_v4" + cfg.SecretKey)
	for _, part := range []string{day, cfg.Region, "oss", "aliyun_v4_request", toSign} {
		h := hmac.New(sha256.New, mac)
		h.Write([]byte(part))
		mac = h.Sum(nil)
	}
	return query.String() + "&x-oss-signature=" + hex.EncodeToString(mac)
}

// isDefaultSignedHeader 报告小写的头名称是否默认参与签名，与 SDK v4.go:63-70 相同。
func isDefaultSignedHeader(low string) bool {
	return low == "content-type" || low == "content-md5" || strings.HasPrefix(low, "x-oss-")
}

// validHeaderValue 报告 s 能否原样作为请求头或凭证字段值：只允许可打印 ASCII
// （0x20 到 0x7E），且首尾不能是空格。
//
// 此前只拒绝控制字符，放行的两类值都会出问题：
//
//   - 首尾空格，如 WithMeta("tag", " v1 ")。签名按裁剪后的 "v1" 计算，Signed.Headers
//     里却是原样的 " v1 "。HTTP/1.1 会在传输中剥掉首尾空格，OSS 存下的是 "v1"，与
//     调用方传入的值不一致；HTTP/2 则规定字段值不得以空格开头或结尾（RFC 9113
//     8.2.1），严格的接入层可以直接拒绝这个请求。
//   - 非 ASCII 字符，如 WithMeta("author", "张三")。Go 能原样发送，但浏览器的 fetch 和
//     XMLHttpRequest、Node.js 都拒绝码点大于 0xFF 的请求头值，直接抛出异常；OSS 文档
//     也没有说明元数据值允许的字符集。全角空格（U+3000）这类 Unicode 空白还会让签名
//     时的裁剪与传输时的裁剪结果不同。
//
// 需要保存这些字符时由调用方先编码（如 URL 编码）。限制为 ASCII 之后，Signed 经 JSON
// 传递也不会再遇到非法 UTF-8 被编码器替换的问题。
func validHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return !strings.HasPrefix(s, " ") && !strings.HasSuffix(s, " ")
}

// escape 对除 RFC 3986 非保留字符（字母、数字和 "-_.~"）外的所有字节做大写百分号编码，
// 用于查询参数的值。
func escape(s string) string {
	return percentEncode(s, false)
}

// escapePath 对对象键做百分号编码，保留路径分隔符 "/"。
func escapePath(key string) string {
	return percentEncode(key, true)
}

// percentEncode 逐字节处理 s：非保留字符原样输出，keepSlash 为 true 时 "/" 也原样输出，
// 其余字节输出为大写的 "%XX"。
//
// 逻辑与 SDK 的 escapePath 相同（v4.go:50-61，字符集见 29-40 行的 noEscape），
// keepSlash 对应 SDK 的 !encodeSep。不同的只有两处写法：字符集直接写成判断而不是
// 查表；"%XX" 用十六进制表拼出，而不是每个字节调用一次 fmt.Fprintf。后者让含中文等
// 需要大量编码的键快了数倍。输出由 TestEscapeMatchesSDK 对照 SDK 的原实现验证。
//
// 此前的写法是 url.QueryEscape 加两次替换：先把 "+" 换回 "%20"，escapePath 再把
// "%2F" 换回 "/"。输出同样正确，但正确性依赖两条不显然的前提：字面的 "+" 已被编码成
// "%2B"，键里本来就有的 "%2F" 已被编码成 "%252F"，所以两次替换都不会误伤。单趟循环
// 没有这类前提，对着 RFC 3986 的字符集就能看出正确性，也不再需要 net/url。
func percentEncode(s string, keepSlash bool) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9',
			c == '-', c == '.', c == '_', c == '~',
			c == '/' && keepSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		}
	}
	return b.String()
}
