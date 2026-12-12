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
	"net/url"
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
//
// 本方法不读取 body。内存中的 Reader 和可定位的流（如 *os.File）在这里就能得到剩余
// 长度：与已签名长度不符时直接返回错误，否则写入 req.ContentLength；剩余长度为 0 时
// 改用 http.NoBody 并关闭传入的 body。管道等其他流只有在签入了长度时才有长度可用。
//
// 文件和其他流还会在发送时核对：实际字节数与长度不符的请求会在发完之前中止，
// HTTP/1.1 与 HTTP/2 下服务端都收不到完整正文。已签名长度为 0 而流的长度未知时
// 返回错误，上传空对象请传 nil 或 http.NoBody。
func (s Signed) NewRequest(ctx context.Context, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, s.Method, s.URL, body)
	if err != nil {
		return nil, err
	}
	signed := int64(-1)
	for k, v := range s.Headers {
		req.Header.Set(k, v)
		if strings.EqualFold(k, "Content-Length") {
			signed, err = strconv.ParseInt(v, 10, 64)
			if err != nil || signed < 0 || strconv.FormatInt(signed, 10) != v {
				return nil, fmt.Errorf("osssign: invalid signed Content-Length %q", v)
			}
		}
	}
	length, err := bodyLength(req, body)
	if err != nil {
		return nil, err
	}
	switch {
	case signed >= 0 && length >= 0 && length != signed:
		return nil, fmt.Errorf("osssign: body length %d does not match signed length %d", length, signed)
	case signed == 0 && length < 0:
		// 有 body 时，net/http 把长度 0 解释为未知长度，不会发送 Content-Length: 0。
		return nil, errors.New("osssign: signed length is zero; pass nil or http.NoBody for an empty upload")
	case signed > 0:
		length = signed
	}
	switch {
	case length == 0:
		if req.Body != nil {
			req.Body.Close()
		}
		req.Body, req.ContentLength = http.NoBody, 0
	case length > 0 && req.ContentLength == 0:
		// net/http 不知道这个流的长度：不设置就会改走 chunked 并丢掉 Content-Length。
		req.Body = &exactReader{ReadCloser: req.Body, left: length}
		req.ContentLength = length
	}
	return req, nil
}

// bodyLength 返回 body 尚未读取的字节数；不读取流就无法得知时返回 -1。
func bodyLength(req *http.Request, body io.Reader) (int64, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return 0, nil
	}
	if req.ContentLength > 0 {
		return req.ContentLength, nil
	}
	seeker, ok := body.(io.Seeker)
	if !ok {
		return -1, nil
	}
	cur, err := seeker.Seek(0, io.SeekCurrent)
	if err != nil {
		return -1, nil // 管道等不可定位的文件
	}
	end, err := seeker.Seek(0, io.SeekEnd)
	if err != nil {
		return -1, nil
	}
	if _, err := seeker.Seek(cur, io.SeekStart); err != nil {
		return 0, fmt.Errorf("osssign: restore body position: %w", err)
	}
	return max(end-cur, 0), nil
}

// exactReader 只交出恰好 left 字节，源更长或更短都报错，让请求在发完之前中止。
// 读满时先确认源已结束，源更长就扣下最后一段：否则 HTTP/1.1 会先把前 left 字节作为
// 完整正文发给 OSS，之后才报告长度不符。源提前结束时 HTTP/2 则根本不会报错。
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
	switch {
	case e.left == 0 && err == nil:
		var extra [1]byte
		if _, err := io.ReadFull(e.ReadCloser, extra[:]); err == nil {
			return 0, errors.New("osssign: body is longer than the signed or detected length")
		} else if err != io.EOF {
			return 0, err
		}
	case e.left > 0 && err == io.EOF:
		err = fmt.Errorf("osssign: body ended %d bytes short of the signed or detected length", e.left)
	}
	return n, err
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

// setLength 与 setMD5 拒绝前后不一致的重复指定：例如 WithBody 之后再用另一个值
// 调用 WithContentLength，签出的 URL 不存在能同时满足两项约束的正文。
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

	// CanonicalQuery 要求按参数名排序，下面就是按该顺序写的，所以它也直接用作 URL 的查询串。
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

func isDefaultSignedHeader(low string) bool {
	return low == "content-type" || low == "content-md5" || strings.HasPrefix(low, "x-oss-")
}

// validHeaderValue 报告 s 能否原样作为请求头或凭证字段值：只允许可打印 ASCII，
// 且首尾不能是空格。
func validHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return !strings.HasPrefix(s, " ") && !strings.HasSuffix(s, " ")
}

// escape 对除 RFC 3986 非保留字符（字母、数字和 "-_.~"）外的所有字节做大写百分号编码。
func escape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// escapePath 对对象键做百分号编码，保留路径分隔符 "/"。
func escapePath(key string) string {
	return strings.ReplaceAll(escape(key), "%2F", "/")
}
