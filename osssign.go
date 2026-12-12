// Package osssign 生成阿里云 OSS 签名版本 4（OSS4-HMAC-SHA256）的预签名请求。
//
// 它只依赖 Go 标准库，不发起网络请求。调用 Sign 给出一个带签名的 URL，以及发请求
// 时必须原样携带的请求头集合：所有显式指定的约束（禁止覆盖、Content-Type、
// Content-MD5、Content-Length、x-oss-meta-* 用户元数据）都被固化进签名里，缺一
// 不可，也无法在请求时篡改。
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
	"sort"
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

	maxSTSTTL = 12 * time.Hour

	metaPrefix = "x-oss-meta-"
)

var (
	methodRegex   = regexp.MustCompile(`^[A-Z]+$`)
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
// 调用方使用 Method 请求 URL，并原样发送 Headers 中的每个请求头。若签名时通过
// WithContentLength 或 WithBody 锁定了长度，Headers 中会包含 "Content-Length"；
// 在 Go 中可直接用 NewRequest 构造 *http.Request，避免 net/http 在未知长度的
// io.Reader 上改走 chunked 编码而丢掉 Content-Length。
type Signed struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
}

// NewRequest 根据签名结果构造一个可直接交给 http.Client.Do 的 *http.Request。
// 已签名的长度会设置到 req.ContentLength。上传空对象时请传 nil 或 http.NoBody。
// 本方法不会读取流。非空流实际发送的字节数必须等于签名指定的长度。
func (s Signed) NewRequest(ctx context.Context, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, s.Method, s.URL, body)
	if err != nil {
		return nil, err
	}
	if raw, ok := s.Headers["Content-Length"]; ok {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 || strconv.FormatInt(n, 10) != raw {
			return nil, fmt.Errorf("osssign: invalid signed Content-Length %q", raw)
		}
		// 有 body 时，net/http 把长度 0 解释为未知长度，可能改用 chunked。
		// 不能静默丢掉调用方传入的流，也不能把已知的长度不符留到发送后才发现。
		empty := req.Body == nil || req.Body == http.NoBody
		switch {
		case n == 0 && !empty:
			return nil, errors.New("osssign: signed length is zero; pass nil or http.NoBody for an empty upload")
		case n == 0:
			req.Body = http.NoBody
		case empty || (req.ContentLength > 0 && req.ContentLength != n):
			return nil, fmt.Errorf("osssign: body length %d does not match signed length %d", req.ContentLength, n)
		}
		req.ContentLength = n
	}
	for k, v := range s.Headers {
		req.Header.Set(k, v)
	}
	return req, nil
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
// 需要校验内容时，请同时签入预期的 Content-MD5。
func WithContentLength(n int64) Option {
	return func(o *options) {
		if n < 0 {
			o.failf("osssign: content length must be >= 0, got %d", n)
			return
		}
		o.contentLength = n
		o.hasContentLen = true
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
// 实际 body 摘要不匹配返回 400 BadDigest。
func WithContentMD5(md5Base64 string) Option {
	return func(o *options) {
		raw, err := base64.StdEncoding.DecodeString(md5Base64)
		if err != nil || len(raw) != md5.Size || base64.StdEncoding.EncodeToString(raw) != md5Base64 {
			o.failf("osssign: Content-MD5 %q must be canonical standard base64 of a 16-byte MD5 digest", md5Base64)
			return
		}
		o.contentMD5 = md5Base64
		o.hasContentMD5 = true
	}
}

// WithBody 同时锁定固定请求体的摘要与字节长度，等价于组合使用
// WithContentMD5(ContentMD5(data)) 与 WithContentLength(int64(len(data)))。
func WithBody(data []byte) Option {
	return func(o *options) {
		o.contentMD5 = ContentMD5(data)
		o.hasContentMD5 = true
		o.contentLength = int64(len(data))
		o.hasContentLen = true
	}
}

// WithContentType 把 Content-Type 签进 URL。
func WithContentType(contentType string) Option {
	return func(o *options) {
		if strings.TrimSpace(contentType) == "" || !validHeaderValue(contentType) {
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
// 仅允许字母、数字和 "-"（签名时统一转为小写）。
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
			o.failf("osssign: meta %q value contains control characters", key)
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
// GET、HEAD、DELETE 不接受 WithBody、WithContentLength 和 WithContentMD5，
// 即使指定空正文或零长度也会返回错误。
func Sign(method string, cfg Config, bucket, key string, opts ...Option) (Signed, error) {
	if !methodRegex.MatchString(method) {
		return Signed{}, fmt.Errorf("osssign: invalid HTTP method %q", method)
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
	if cfg.SecurityToken != "" && !validHeaderValue(cfg.SecurityToken) {
		return Signed{}, errors.New("osssign: securityToken contains control characters")
	}
	if !bucketRegex.MatchString(bucket) {
		return Signed{}, fmt.Errorf("osssign: invalid bucket %q", bucket)
	}
	if len(key) == 0 || len(key) > 1023 || !utf8.ValidString(key) || key[0] == '/' || key[0] == '\\' {
		return Signed{}, errors.New("osssign: key must be 1 to 1023 UTF-8 bytes and must not start with a slash or backslash")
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
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodDelete:
		if o.hasContentLen || o.hasContentMD5 {
			return Signed{}, fmt.Errorf("osssign: %s does not support WithBody, WithContentLength or WithContentMD5", method)
		}
	}
	if cfg.SecurityToken != "" && o.ttl > maxSTSTTL {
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

	q := signQuery(method, bucket, key, cfg, headers, additional, o.ttl, now)
	host := "oss-" + cfg.Region + ".aliyuncs.com"
	if o.internal {
		host = "oss-" + cfg.Region + "-internal.aliyuncs.com"
	}
	rawQuery := strings.ReplaceAll(q.Encode(), "+", "%20")
	return Signed{
		URL:     "https://" + bucket + "." + host + "/" + escapePath(key) + "?" + rawQuery,
		Method:  method,
		Headers: headers,
	}, nil
}

// signQuery 计算 OSS V4 URL 签名的查询参数。
//
// 在 OSS V4 中，Content-Type、Content-MD5 与所有 x-oss-* 请求头一旦存在即默认参与
// 签名；其他要固化的请求头（如 Content-Length）还须同时列入 x-oss-additional-headers
// 查询参数与 CanonicalRequest 的 AdditionalHeaders 行。HashedPayload 在 OSS V4 URL
// 签名中固定为 UNSIGNED-PAYLOAD。
func signQuery(method, bucket, key string, cfg Config, headers map[string]string, additional []string, ttl time.Duration, now time.Time) url.Values {
	now = now.UTC()
	day := now.Format("20060102")
	scope := day + "/" + cfg.Region + "/oss/aliyun_v4_request"
	q := url.Values{
		"x-oss-signature-version": {"OSS4-HMAC-SHA256"},
		"x-oss-credential":        {cfg.AccessKey + "/" + scope},
		"x-oss-date":              {now.Format("20060102T150405Z")},
		"x-oss-expires":           {strconv.FormatInt(int64(ttl/time.Second), 10)},
	}
	if cfg.SecurityToken != "" {
		q.Set("x-oss-security-token", cfg.SecurityToken)
	}

	addSet := make(map[string]struct{}, len(additional))
	var addList []string
	for _, h := range additional {
		low := strings.ToLower(h)
		if isDefaultSignedHeader(low) {
			continue
		}
		if _, dup := addSet[low]; !dup {
			addSet[low] = struct{}{}
			addList = append(addList, low)
		}
	}
	sort.Strings(addList)
	addJoined := strings.Join(addList, ";")
	if addJoined != "" {
		q.Set("x-oss-additional-headers", addJoined)
	}

	// 被签名的请求头按小写名称排序（而不是按 "name:value" 整行排序，否则
	// "x-oss-meta-a-b:..." 会因 '-' < ':' 排到 "x-oss-meta-a:..." 前面）。
	values := make(map[string]string, len(headers))
	var names []string
	for k, v := range headers {
		low := strings.ToLower(k)
		if _, extra := addSet[low]; isDefaultSignedHeader(low) || extra {
			values[low] = strings.TrimSpace(v)
			names = append(names, low)
		}
	}
	sort.Strings(names)
	var signedHeaders strings.Builder
	for _, name := range names {
		signedHeaders.WriteString(name)
		signedHeaders.WriteByte(':')
		signedHeaders.WriteString(values[name])
		signedHeaders.WriteByte('\n')
	}

	params := make([]string, 0, len(q))
	for k := range q {
		params = append(params, escape(k)+"="+escape(q.Get(k)))
	}
	sort.Strings(params)

	canonical := method + "\n" +
		"/" + bucket + "/" + escapePath(key) + "\n" +
		strings.Join(params, "&") + "\n" +
		signedHeaders.String() + "\n" +
		addJoined + "\n" +
		"UNSIGNED-PAYLOAD"
	hashed := sha256.Sum256([]byte(canonical))
	toSign := "OSS4-HMAC-SHA256\n" + q.Get("x-oss-date") + "\n" + scope + "\n" + hex.EncodeToString(hashed[:])

	mac := []byte("aliyun_v4" + cfg.SecretKey)
	for _, part := range []string{day, cfg.Region, "oss", "aliyun_v4_request", toSign} {
		h := hmac.New(sha256.New, mac)
		h.Write([]byte(part))
		mac = h.Sum(nil)
	}
	q.Set("x-oss-signature", hex.EncodeToString(mac))
	return q
}

func isDefaultSignedHeader(low string) bool {
	return low == "content-type" || low == "content-md5" || strings.HasPrefix(low, "x-oss-")
}

// validHeaderValue 报告 s 能否安全地作为请求头或凭证字段值：不允许控制字符（含 \r、\n、\t）。
func validHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// escape 对除 RFC 3986 非保留字符（字母、数字和 "-_.~"）外的所有字节做大写百分号编码。
func escape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// escapePath 对对象键做百分号编码，保留路径分隔符 "/"。
func escapePath(key string) string {
	return strings.ReplaceAll(escape(key), "%2F", "/")
}
