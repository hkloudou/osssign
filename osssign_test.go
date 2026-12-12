package osssign

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSignMatchesOfficialSDK 对照阿里云官方 Go SDK（aliyun-oss-go-sdk v3.0.2 与
// alibabacloud-oss-go-sdk-v2 v1.6.2）在同一时刻、同一参数下算出的 V4 签名。
func TestSignMatchesOfficialSDK(t *testing.T) {
	at, err := time.Parse("20060102T150405Z", "20261211T150706Z")
	if err != nil {
		t.Fatal(err)
	}
	baseCfg := Config{
		Region:    "cn-hangzhou",
		AccessKey: "ak-example",
		SecretKey: "sk-example-secret",
	}
	body := []byte(`{"a":1,"name":"lake"}`)
	bodyMD5 := ContentMD5(body)
	if bodyMD5 != "7rZQasENMAs9BpGnKEYcIw==" {
		t.Fatalf("ContentMD5 = %q, want 7rZQasENMAs9BpGnKEYcIw==", bodyMD5)
	}

	cases := []struct {
		name     string
		method   string
		cfg      Config
		key      string
		opts     []Option
		wantSig  string
		wantAddH string
	}{
		{
			name:    "get_without_headers",
			method:  http.MethodGet,
			cfg:     baseCfg,
			key:     "acme/c42/orders/1700000000_5.snap",
			wantSig: "521f28135be64ed017463b5d511f74f45e6805582f076fd3132caeb5560c745b",
		},
		{
			name:    "delete_without_headers",
			method:  http.MethodDelete,
			cfg:     baseCfg,
			key:     "acme/c42/orders/0123456789abcdef0123456789abcdef.dat",
			wantSig: "b518123534ee369db652aed11c555deae81d8d03fba32d362893e0938ce2a657",
		},
		{
			name:    "put_without_headers",
			method:  http.MethodPut,
			cfg:     baseCfg,
			key:     "acme/c42/orders/1700000000_5.snap",
			wantSig: "a5af182c86a16dbd6f8694212aa3cb73a37ada2b71b4ba75f820a7de11a3319e",
		},
		{
			name:   "put_forbid_overwrite_meta_content_type",
			method: http.MethodPut,
			cfg:    baseCfg,
			key:    "e853~/acme/.common/c42/orders/0123456789abcdef0123456789abcdef.dat",
			opts: []Option{
				WithForbidOverwrite(),
				WithMeta("path", "/profile/name_$1"),
				WithMeta("merge-type", "2"),
				WithContentType("application/json"),
			},
			wantSig: "2fab9aef097e2ddd8001cd7d5e9bfb6edf0d5ee66bd3c24527511cf93d0b550b",
		},
		{
			name:   "put_fixed_body_with_all_constraints",
			method: http.MethodPut,
			cfg:    baseCfg,
			key:    "e853~/acme/.common/c42/orders/0123456789abcdef0123456789abcdef.dat",
			opts: []Option{
				WithForbidOverwrite(),
				WithMeta("path", "/profile/name_$1"),
				WithMeta("merge-type", "2"),
				WithContentType("application/json"),
				WithContentMD5(bodyMD5),
				WithContentLength(int64(len(body))),
			},
			wantSig:  "9f04a9e2c86d1a8cdf1e0e7fbe8ad177707cb0e7ecebb622ea0cbd7b4d834173",
			wantAddH: "content-length",
		},
		{
			name:     "put_zero_content_length",
			method:   http.MethodPut,
			cfg:      baseCfg,
			key:      "empty/0.dat",
			opts:     []Option{WithContentLength(0)},
			wantSig:  "3739f13ab713e7caf7123be276639bd4bb389acb4392f50fdc0766ce0d8c07ff",
			wantAddH: "content-length",
		},
		{
			name:   "put_sts_token_and_special_chars_in_key",
			method: http.MethodPut,
			cfg: Config{
				Region:        "cn-hangzhou",
				AccessKey:     "ak-example",
				SecretKey:     "sk-example-secret",
				SecurityToken: "CAIS+test/token=123",
			},
			key:      "dir/中文 a+b~1.json",
			opts:     []Option{WithBody(body)},
			wantSig:  "62c3c844c2228e80559731e3be4dbad501180cda4ebe0a862083fe3fec025dd6",
			wantAddH: "content-length",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := append([]Option{WithNow(at), WithTTL(900 * time.Second)}, tc.opts...)
			s, err := Sign(tc.method, tc.cfg, "bkt", tc.key, opts...)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			u, err := url.Parse(s.URL)
			if err != nil {
				t.Fatalf("url.Parse: %v", err)
			}
			q := u.Query()
			if got := q.Get("x-oss-signature"); got != tc.wantSig {
				t.Errorf("signature = %s, want SDK %s", got, tc.wantSig)
			}
			if got := q.Get("x-oss-additional-headers"); got != tc.wantAddH {
				t.Errorf("x-oss-additional-headers = %q, want %q", got, tc.wantAddH)
			}
			if q.Get("x-oss-credential") != "ak-example/20261211/cn-hangzhou/oss/aliyun_v4_request" ||
				q.Get("x-oss-expires") != "900" ||
				q.Get("x-oss-date") != "20261211T150706Z" ||
				q.Get("x-oss-signature-version") != "OSS4-HMAC-SHA256" {
				t.Errorf("unexpected query params: %v", q)
			}
			if strings.Contains(u.RawQuery, "+") {
				t.Errorf("RawQuery contains unescaped '+': %s", u.RawQuery)
			}
		})
	}
}

// sdkEscapePath 照抄阿里云官方 Go SDK github.com/aliyun/alibabacloud-oss-go-sdk-v2
// v1.6.2 的 oss/signer/v4.go：字符集来自 29-40 行的 noEscape（原文是在 init 里填好的
// 查找表，这里写成等价的判断），函数体来自 50-61 行的 escapePath。它只用作
// TestEscapeMatchesSDK 的参照，不要改动。
func sdkEscapePath(path string, encodeSep bool) string {
	noEscape := func(c byte) bool {
		return (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' ||
			c == '.' ||
			c == '_' ||
			c == '~'
	}
	var buf bytes.Buffer
	for i := 0; i < len(path); i++ {
		c := path[i]
		if noEscape(c) || (c == '/' && !encodeSep) {
			buf.WriteByte(c)
		} else {
			fmt.Fprintf(&buf, "%%%02X", c)
		}
	}
	return buf.String()
}

// TestEscapeMatchesSDK 验证 escape 和 escapePath 与 SDK 的实现输出逐字节相同。
// 除了穷举单字节和双字节，还覆盖由 "%"、"2"、"F"、"/"、空格、"+" 等组成的各种组合：
// 这些是改用单趟循环之前、基于 url.QueryEscape 加替换的写法最容易出错的输入，留作
// 回归用例。
func TestEscapeMatchesSDK(t *testing.T) {
	check := func(s string) {
		if got, want := escape(s), sdkEscapePath(s, true); got != want {
			t.Fatalf("escape(%q) = %q, SDK gives %q", s, got, want)
		}
		if got, want := escapePath(s), sdkEscapePath(s, false); got != want {
			t.Fatalf("escapePath(%q) = %q, SDK gives %q", s, got, want)
		}
	}
	for i := 0; i < 256; i++ {
		check(string([]byte{byte(i)}))
		for j := 0; j < 256; j++ {
			check(string([]byte{byte(i), byte(j)}))
		}
	}
	// 由这些字符组成的、长度不超过 5 的所有字符串。
	const alphabet = "%2Ff/5 +"
	var all func(prefix string, depth int)
	all = func(prefix string, depth int) {
		check(prefix)
		if depth == 0 {
			return
		}
		for i := 0; i < len(alphabet); i++ {
			all(prefix+alphabet[i:i+1], depth-1)
		}
	}
	all("", 5)
	for _, s := range []string{"dir/中文 a+b~1.json", "emoji😀", "a//b", "100%/x", "\x00\xff", strings.Repeat("中", 341)} {
		check(s)
	}
}

// TestSignOrdersHeadersByName 验证元数据键名前缀重叠时按头名称（而非 "name:value" 整行）排序，
// 结果与阿里云官方 Go SDK 完全一致。
func TestSignOrdersHeadersByName(t *testing.T) {
	at, err := time.Parse("20060102T150405Z", "20261212T050334Z")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Region: "cn-hangzhou", AccessKey: "ak-example", SecretKey: "sk-example-secret"}
	for _, tc := range []struct {
		names []string
		want  string
	}{
		{[]string{"path", "merge-type"}, "65138fe67bc2aa60d64bd9169e788744c71c420e7bf926de67543456f2598974"},
		{[]string{"type", "user"}, "15ae36d8c1c9628fb7d042b672ee42eb50587611ce467ace3543b9dcf77a153e"},
		{[]string{"a", "a-b"}, "58643e940a5c9bc8b7b4dfc87e504aea81f1e62c11c1de2167426d29fc647019"},
		{[]string{"a", "a1"}, "47d27a12421bbba9b659c2e496a61628bd40d80955232e3818ea7ce8572c6ad8"},
		{[]string{"foo", "foo-bar"}, "026904e1378e7dc457ea0d5bac16fe0fa951bb71448d034911ffa795f48cb6ab"},
		{[]string{"a", "a-b", "a1", "ab", "b"}, "cdf5ca3cb8579661fb0ec2209fbdf525d93ab69cb3d7d0d4510e83bbcb3a6ee9"},
	} {
		opts := []Option{WithNow(at), WithTTL(900 * time.Second), WithForbidOverwrite()}
		for i, name := range tc.names {
			opts = append(opts, WithMeta(name, fmt.Sprintf("v%d", i)))
		}
		s, err := Sign(http.MethodPut, cfg, "bkt", "acme/c42/orders/0123456789abcdef0123456789abcdef.dat", opts...)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(s.URL)
		if got := u.Query().Get("x-oss-signature"); got != tc.want {
			t.Errorf("metadata %v: signature %s, want SDK %s", tc.names, got, tc.want)
		}
	}
}

// TestOptionsAndEndpoints 检查各选项生成的 URL 主机、Headers 覆盖关系及幂等性。
func TestOptionsAndEndpoints(t *testing.T) {
	at := time.Unix(1796990000, 0)
	cfg := Config{Region: "cn-shanghai", AccessKey: "ak", SecretKey: "sk"}
	body := []byte(`{"delta":42}`)

	pub, err := Sign(http.MethodPut, cfg, "my-bucket", "ns/obj.json",
		WithNow(at),
		WithForbidOverwrite(),
		WithContentType("application/json"),
		WithBody(body),
		WithMeta("Path", "/a"),
		WithMeta("path", "/b"), // 同名键（忽略大小写）后者覆盖前者
		WithMeta("merge-type", "2"),
	)
	if err != nil {
		t.Fatalf("Sign public: %v", err)
	}
	if !strings.HasPrefix(pub.URL, "https://my-bucket.oss-cn-shanghai.aliyuncs.com/ns/obj.json?") {
		t.Fatalf("unexpected public URL: %s", pub.URL)
	}
	if pub.Headers["x-oss-forbid-overwrite"] != "true" ||
		pub.Headers["Content-Type"] != "application/json" ||
		pub.Headers["Content-MD5"] != ContentMD5(body) ||
		pub.Headers["Content-Length"] != strconv.Itoa(len(body)) ||
		pub.Headers["x-oss-meta-path"] != "/b" ||
		pub.Headers["x-oss-meta-merge-type"] != "2" ||
		len(pub.Headers) != 6 {
		t.Fatalf("unexpected headers: %#v", pub.Headers)
	}

	internal, err := Sign(http.MethodPut, cfg, "my-bucket", "ns/obj.json",
		WithNow(at),
		WithInternal(),
		WithForbidOverwrite(),
		WithContentType("application/json"),
		WithContentMD5(ContentMD5(body)),
		WithContentLength(int64(len(body))),
		WithMeta("path", "/b"),
		WithMeta("merge-type", "2"),
	)
	if err != nil {
		t.Fatalf("Sign internal: %v", err)
	}
	if !strings.HasPrefix(internal.URL, "https://my-bucket.oss-cn-shanghai-internal.aliyuncs.com/ns/obj.json?") {
		t.Fatalf("unexpected internal URL: %s", internal.URL)
	}
	uPub, _ := url.Parse(pub.URL)
	uInt, _ := url.Parse(internal.URL)
	if uPub.Query().Get("x-oss-signature") != uInt.Query().Get("x-oss-signature") {
		t.Fatalf("public and internal signatures differed: %s vs %s",
			uPub.Query().Get("x-oss-signature"), uInt.Query().Get("x-oss-signature"))
	}
}

// TestValidationRejectsInvalidInputs 确保非法方法、地域、凭证、bucket、key 或选项值全部在本地被拦截。
func TestValidationRejectsInvalidInputs(t *testing.T) {
	cfg := Config{Region: "cn-hangzhou", AccessKey: "ak", SecretKey: "sk"}

	badCalls := []struct {
		name   string
		method string
		cfg    Config
		bucket string
		key    string
		opts   []Option
	}{
		{"empty_method", "", cfg, "bkt", "a.dat", nil},
		{"lowercase_method", "put", cfg, "bkt", "a.dat", nil},
		{"newline_method", "PUT\nGET", cfg, "bkt", "a.dat", nil},
		{"post_method", http.MethodPost, cfg, "bkt", "a.dat", nil},
		{"options_method", http.MethodOptions, cfg, "bkt", "a.dat", nil},
		{"patch_method", http.MethodPatch, cfg, "bkt", "a.dat", nil},
		{"misspelled_method", "DELET", cfg, "bkt", "a.dat", nil},
		{"oss_prefix_region", http.MethodPut, Config{Region: "oss-cn-hangzhou", AccessKey: "ak", SecretKey: "sk"}, "bkt", "a.dat", nil},
		{"endpoint_as_region", http.MethodPut, Config{Region: "oss-cn-hangzhou.aliyuncs.com", AccessKey: "ak", SecretKey: "sk"}, "bkt", "a.dat", nil},
		{"empty_ak", http.MethodPut, Config{Region: "cn-hangzhou", AccessKey: "", SecretKey: "sk"}, "bkt", "a.dat", nil},
		{"slash_in_ak", http.MethodPut, Config{Region: "cn-hangzhou", AccessKey: "ak/evil", SecretKey: "sk"}, "bkt", "a.dat", nil},
		{"empty_sk", http.MethodPut, Config{Region: "cn-hangzhou", AccessKey: "ak", SecretKey: ""}, "bkt", "a.dat", nil},
		{"newline_token", http.MethodPut, Config{Region: "cn-hangzhou", AccessKey: "ak", SecretKey: "sk", SecurityToken: "tok\nen"}, "bkt", "a.dat", nil},
		{"uppercase_bucket", http.MethodPut, cfg, "MyBucket", "a.dat", nil},
		{"dot_in_bucket", http.MethodPut, cfg, "bkt.evil.com", "a.dat", nil},
		{"leading_hyphen_bucket", http.MethodPut, cfg, "-bkt", "a.dat", nil},
		{"short_bucket", http.MethodPut, cfg, "ab", "a.dat", nil},
		{"long_bucket", http.MethodPut, cfg, strings.Repeat("b", 64), "a.dat", nil},
		{"empty_key", http.MethodPut, cfg, "bkt", "", nil},
		{"leading_slash_key", http.MethodPut, cfg, "bkt", "/a.dat", nil},
		{"leading_backslash_key", http.MethodPut, cfg, "bkt", "\\a.dat", nil},
		{"invalid_utf8_key", http.MethodPut, cfg, "bkt", "a\xff", nil},
		{"oversized_key", http.MethodPut, cfg, "bkt", strings.Repeat("中", 342), nil},
		{"dot_key", http.MethodPut, cfg, "bkt", ".", nil},
		{"dot_dot_key", http.MethodPut, cfg, "bkt", "..", nil},
		{"leading_dot_segment", http.MethodPut, cfg, "bkt", "./a.dat", nil},
		{"inner_dot_dot_segment", http.MethodGet, cfg, "bkt", "a/../b.dat", nil},
		{"trailing_dot_segment", http.MethodPut, cfg, "bkt", "a/.", nil},
		{"non_ascii_ak", http.MethodPut, Config{Region: "cn-hangzhou", AccessKey: "ak密钥", SecretKey: "sk"}, "bkt", "a.dat", nil},
		{"non_ascii_token", http.MethodPut, Config{Region: "cn-hangzhou", AccessKey: "ak", SecretKey: "sk", SecurityToken: "令牌"}, "bkt", "a.dat", nil},
		{"ttl_too_short", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithTTL(500 * time.Millisecond)}},
		{"ttl_zero", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithTTL(0)}},
		{"ttl_over_7d", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithTTL(7*24*time.Hour + time.Second)}},
		{"sts_ttl_over_12h", http.MethodPut, Config{Region: cfg.Region, AccessKey: "ak", SecretKey: "sk", SecurityToken: "sts"}, "bkt", "a.dat", []Option{WithTTL(12*time.Hour + time.Second)}},
		{"negative_length", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentLength(-1)}},
		{"hex_md5_instead_of_base64", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentMD5("d41d8cd98f00b204e9800998ecf8427e")}},
		{"short_base64_md5", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentMD5("YWJj")}},
		{"empty_content_type", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentType("   ")}},
		{"newline_in_content_type", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentType("text/plain\r\nx-oss-copy-source: /b/k")}},
		{"prefixed_meta_key", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithMeta("x-oss-meta-path", "/a")}},
		{"invalid_meta_key", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithMeta("bad_key", "v")}},
		{"newline_in_meta_val", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithMeta("path", "/a\nx-oss-object-acl: public-read")}},
		{"non_ascii_meta_val", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithMeta("author", "张三")}},
		{"leading_space_meta_val", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithMeta("tag", " v1")}},
		{"trailing_space_meta_val", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithMeta("tag", "v1 ")}},
		{"del_in_meta_val", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithMeta("tag", "v\x7f1")}},
		{"padded_content_type", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentType(" application/json ")}},
		{"non_ascii_content_type", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentType("text/plain; name=文件")}},
		{"body_then_other_length", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithBody([]byte("hello")), WithContentLength(100)}},
		{"length_then_other_body", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentLength(0), WithBody([]byte("hello"))}},
		{"body_then_other_md5", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithBody([]byte("hello")), WithContentMD5(ContentMD5([]byte("world")))}},
		{"two_lengths", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentLength(1), WithContentLength(2)}},
		{"zero_length_with_non_empty_md5", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentLength(0), WithContentMD5(ContentMD5([]byte("hello")))}},
		{"non_empty_md5_with_zero_length", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentMD5(ContentMD5([]byte("hello"))), WithContentLength(0)}},
		{"length_with_empty_md5", http.MethodPut, cfg, "bkt", "a.dat", []Option{WithContentLength(5), WithContentMD5(ContentMD5(nil))}},
	}
	for _, tc := range badCalls {
		t.Run(tc.name, func(t *testing.T) {
			if s, err := Sign(tc.method, tc.cfg, tc.bucket, tc.key, tc.opts...); err == nil {
				t.Errorf("expected error, got Signed=%+v", s)
			}
		})
	}
}

// TestSignRejectsUploadOptionsForNonPut 确保上传约束只能签进 PUT：签进其他方法的 URL
// 要么因为常规下载不带这些头而 403，要么带上了也不起任何作用。
func TestSignRejectsUploadOptionsForNonPut(t *testing.T) {
	cfg := Config{Region: "cn-hangzhou", AccessKey: "ak", SecretKey: "sk"}
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			if _, err := Sign(method, cfg, "bkt", "test.dat", WithTTL(time.Minute)); err != nil {
				t.Fatalf("signing without body options: %v", err)
			}
			for _, tc := range []struct {
				name string
				opt  Option
			}{
				{"empty_body", WithBody(nil)},
				{"body", WithBody([]byte("data"))},
				{"zero_length", WithContentLength(0)},
				{"length", WithContentLength(4)},
				{"md5", WithContentMD5(ContentMD5([]byte("data")))},
				{"content_type", WithContentType("application/json")},
				{"forbid_overwrite", WithForbidOverwrite()},
				{"meta", WithMeta("path", "/a")},
			} {
				t.Run(tc.name, func(t *testing.T) {
					signed, err := Sign(method, cfg, "bkt", "test.dat", tc.opt)
					if err == nil || !strings.Contains(err.Error(), method) || signed.URL != "" {
						t.Fatalf("expected a %s validation error and no URL, got %v (URL present: %t)", method, err, signed.URL != "")
					}
				})
			}
		})
	}
}

func TestSigningLimits(t *testing.T) {
	cfg := Config{Region: "cn-hangzhou", AccessKey: "ak", SecretKey: "sk"}
	key := strings.Repeat("中", 341)
	for token, ttl := range map[string]time.Duration{"": 7 * 24 * time.Hour, "sts": 12 * time.Hour} {
		cfg.SecurityToken = token
		signed, err := Sign(http.MethodPut, cfg, strings.Repeat("b", 63), key, WithTTL(ttl))
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(signed.URL)
		if err != nil || u.Path != "/"+key || u.Query().Get("x-oss-expires") != strconv.Itoa(int(ttl/time.Second)) {
			t.Fatalf("unexpected signing result at TTL %s: %v", ttl, err)
		}
	}
}

func TestSignedLengthMismatch(t *testing.T) {
	cfg := Config{Region: "cn-hangzhou", AccessKey: "ak", SecretKey: "sk"}
	for _, tc := range []struct {
		length int64
		body   io.Reader
	}{
		{3, nil},
		{3, bytes.NewReader(nil)},
		{3, strings.NewReader("too long")},
		{0, strings.NewReader("not empty")},
		{0, io.LimitReader(strings.NewReader("unknown"), 7)},
	} {
		signed, err := Sign(http.MethodPut, cfg, "bkt", "test.dat", WithContentLength(tc.length))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signed.NewRequest(context.Background(), tc.body); err == nil {
			t.Errorf("accepted %T for signed length %d", tc.body, tc.length)
		}
	}
}

// TestKeysWithDotsThatAreNotSegments 确认只拒绝恰好是 "." 或 ".." 的路径段。
func TestKeysWithDotsThatAreNotSegments(t *testing.T) {
	cfg := Config{Region: "cn-hangzhou", AccessKey: "ak", SecretKey: "sk"}
	for _, key := range []string{".hidden", "a..b", "a/.b", "...", "a/b.", "a//b", "dir/"} {
		if _, err := Sign(http.MethodPut, cfg, "bkt", key); err != nil {
			t.Errorf("key %q: %v", key, err)
		}
	}
}

// TestBodyOptionsMustAgree 确认重复指定相同的长度与摘要不报错，并且 WithBody 在调用时
// 就已算好摘要。
func TestBodyOptionsMustAgree(t *testing.T) {
	cfg := Config{Region: "cn-hangzhou", AccessKey: "ak", SecretKey: "sk"}
	data := []byte("hello")
	want := ContentMD5(data)
	opt := WithBody(data)
	copy(data, "HELLO")
	signed, err := Sign(http.MethodPut, cfg, "bkt", "a.dat", opt, WithContentLength(5), WithContentMD5(want))
	if err != nil {
		t.Fatal(err)
	}
	if signed.Headers["Content-MD5"] != want || signed.Headers["Content-Length"] != "5" {
		t.Fatalf("unexpected headers: %v", signed.Headers)
	}

	// 空正文的长度与摘要分开指定时也必须相符。
	if ContentMD5(nil) != emptyMD5 {
		t.Fatalf("emptyMD5 = %q, want %q", emptyMD5, ContentMD5(nil))
	}
	if _, err := Sign(http.MethodPut, cfg, "bkt", "a.dat", WithContentLength(0), WithContentMD5(emptyMD5)); err != nil {
		t.Fatal(err)
	}
}

// tempFile 返回一个内容为 content、读取位置在 skip 处的临时文件。
func tempFile(t *testing.T, content string, skip int64) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "body-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(skip, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	return f
}

// TestNewRequestBodyLength 验证 NewRequest 对内存 Reader、文件与管道的长度判定。
func TestNewRequestBodyLength(t *testing.T) {
	ctx := context.Background()
	const target = "https://bkt.oss-cn-hangzhou.aliyuncs.com/a.dat"
	signedLength := func(key string, n int) Signed {
		return Signed{URL: target, Method: http.MethodPut, Headers: map[string]string{key: strconv.Itoa(n)}}
	}
	unsigned := Signed{URL: target, Method: http.MethodPut}
	pipe, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	defer w.Close()

	// 签入了长度：内存 Reader 当场核对，文件和其他流按已签名长度发送。
	for _, tc := range []struct {
		name   string
		signed Signed
		body   io.Reader
		want   string // 期望发出的正文
	}{
		{"reader_matches", signedLength("Content-Length", 5), strings.NewReader("hello"), "hello"},
		{"file_matches", signedLength("Content-Length", 5), tempFile(t, "hello", 0), "hello"},
		{"rest_of_file_matches", signedLength("Content-Length", 3), tempFile(t, "hello", 2), "llo"},
		{"lowercase_header_name", signedLength("content-length", 5), io.LimitReader(strings.NewReader("hello"), 5), "hello"},
		{"nil_for_zero", signedLength("Content-Length", 0), nil, ""},
		{"no_body_for_zero", signedLength("Content-Length", 0), http.NoBody, ""},
		{"empty_reader_for_zero", signedLength("Content-Length", 0), strings.NewReader(""), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := tc.signed.NewRequest(ctx, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			if req.ContentLength != int64(len(tc.want)) {
				t.Errorf("ContentLength = %d, want %d", req.ContentLength, len(tc.want))
			}
			if tc.want == "" {
				if req.Body != nil && req.Body != http.NoBody {
					t.Errorf("empty upload must have no body, got %T", req.Body)
				}
				return
			}
			got, err := io.ReadAll(req.Body)
			if err != nil || string(got) != tc.want {
				t.Errorf("body = %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	// Linux 伪文件的 Seek 偏移量不反映可读长度：/proc 下报告 0，/sys 下报告 4096。
	// 按实际内容的长度签名后必须能原样发出，不能被判为空正文或长度不符。
	for _, path := range []string{"/proc/self/cmdline", "/sys/devices/system/cpu/online"} {
		content, err := os.ReadFile(path)
		if err != nil || len(content) == 0 {
			continue // 非 Linux 或沙箱中不可读
		}
		t.Run(path, func(t *testing.T) {
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			req, err := signedLength("Content-Length", len(content)).NewRequest(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(req.Body); err != nil || !bytes.Equal(got, content) {
				t.Errorf("body = %q, %v; want %q", got, err, content)
			}
		})
	}

	// 没有签入长度：文件和管道原样交给 net/http，不设置长度，也不替换正文。
	for name, body := range map[string]io.Reader{"pipe": pipe, "file": tempFile(t, "hello", 0), "empty_file": tempFile(t, "", 0)} {
		req, err := unsigned.NewRequest(ctx, body)
		if err != nil || req.ContentLength != 0 || req.Body == nil || req.Body == http.NoBody {
			t.Errorf("unsigned %s must stay a stream of unknown length: %v", name, err)
		}
	}

	for _, tc := range []struct {
		name   string
		signed Signed
		body   io.Reader
	}{
		{"reader_longer_than_signed", signedLength("Content-Length", 3), strings.NewReader("hello")},
		{"reader_shorter_than_signed", signedLength("Content-Length", 9), strings.NewReader("hello")},
		{"nil_for_signed_length", signedLength("Content-Length", 3), nil},
		{"reader_for_signed_zero", signedLength("Content-Length", 0), strings.NewReader("hello")},
		{"file_for_signed_zero", signedLength("Content-Length", 0), tempFile(t, "hello", 0)},
		{"empty_file_for_signed_zero", signedLength("Content-Length", 0), tempFile(t, "", 0)},
		{"pipe_for_signed_zero", signedLength("Content-Length", 0), pipe},
		{"non_numeric_length", Signed{URL: target, Method: http.MethodPut, Headers: map[string]string{"Content-Length": "abc"}}, nil},
		{"non_canonical_length", Signed{URL: target, Method: http.MethodPut, Headers: map[string]string{"Content-Length": "05"}}, nil},
		{"negative_length", signedLength("content-length", -1), nil},
		{"invalid_url", Signed{URL: "://", Method: http.MethodPut}, nil},
		{"length_twice_in_different_case", Signed{URL: target, Method: http.MethodPut, Headers: map[string]string{"Content-Length": "5", "content-length": "10"}}, strings.NewReader("hello")},
		{"header_twice_in_different_case", Signed{URL: target, Method: http.MethodPut, Headers: map[string]string{"Content-Type": "a/b", "content-type": "c/d"}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.signed.NewRequest(ctx, tc.body); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

// TestStreamLengthEnforcedOnTheWire 验证文件和其他长度未知的流在 HTTP/1.1 与 HTTP/2 下
// 行为一致：恰好等于签名长度时上传成功；更长、更短或中途出错时，服务端都收不到完整正文。
func TestStreamLengthEnforcedOnTheWire(t *testing.T) {
	stream := func(parts ...string) io.Reader {
		readers := make([]io.Reader, len(parts))
		for i, part := range parts {
			readers[i] = strings.NewReader(part)
		}
		return io.MultiReader(readers...) // 长度对 net/http 未知
	}
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		for _, tc := range []struct {
			name     string
			body     io.Reader
			complete bool
		}{
			{"exact", stream("hel", "lo"), true},
			{"exact_file", tempFile(t, "hello", 0), true},
			{"longer_file", tempFile(t, "helloWORLD", 0), false},
			{"shorter_file", tempFile(t, "hel", 0), false},
			{"empty_file", tempFile(t, "", 0), false},
			{"longer", stream("hel", "lo", "WORLD"), false},
			{"longer_in_one_read", io.LimitReader(strings.NewReader("helloWORLD"), 10), false},
			{"shorter", stream("hel"), false},
			{"source_fails_after_signed_length", io.MultiReader(strings.NewReader("hello"), failingReader{}), false},
			{"source_fails_with_last_bytes", &failingReader{data: "hello"}, false},
			{"source_fails_midway", &failingReader{data: "hel"}, false},
		} {
			t.Run(proto+"/"+tc.name, func(t *testing.T) {
				var complete atomic.Bool
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Proto != proto {
						t.Errorf("served over %s, want %s", r.Proto, proto)
					}
					if body, err := io.ReadAll(r.Body); err == nil && r.ContentLength == 5 && string(body) == "hello" {
						complete.Store(true)
					}
				}))
				srv.EnableHTTP2 = proto == "HTTP/2.0"
				srv.StartTLS()
				signed := Signed{URL: srv.URL + "/a.dat", Method: http.MethodPut, Headers: map[string]string{"Content-Length": "5"}}
				req, err := signed.NewRequest(context.Background(), tc.body)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := srv.Client().Do(req)
				if err == nil {
					resp.Body.Close()
				}
				srv.Close() // 等待处理函数结束
				if (err == nil) != tc.complete || complete.Load() != tc.complete {
					t.Errorf("client error = %v, server received the complete body = %t, want complete = %t", err, complete.Load(), tc.complete)
				}
			})
		}
	}
}

// failingReader 在同一次 Read 里交出 data 并报告错误。io.Reader 允许这样返回，带尾部
// 校验的解密或解压流在读出最后一块时发现校验失败就是如此。
type failingReader struct{ data string }

func (f failingReader) Read(p []byte) (int, error) {
	return copy(p, f.data), errors.New("source failed")
}

// toFake 把任何发往虚拟 OSS 主机的请求转给本地 httptest 服务器，同时保留原始 Host。
type toFake struct {
	server *url.URL
}

func (f toFake) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = r.URL.Host
	r.URL.Scheme, r.URL.Host = f.server.Scheme, f.server.Host
	return http.DefaultTransport.RoundTrip(r)
}

// TestEndToEndFakeOSS 模拟 OSS V4 服务端验签、Content-MD5 校验、Content-Length 校验与禁止覆盖语义，
// 并验证 Signed.NewRequest 在字节切片、空对象与未知长度流（io.LimitReader）上的线上行为。
func TestEndToEndFakeOSS(t *testing.T) {
	cfg := Config{Region: "cn-hangzhou", AccessKey: "ak-live", SecretKey: "sk-live"}

	var mu sync.Mutex
	stored := map[string][]byte{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		bucket, _, _ := strings.Cut(r.Host, ".")
		key := strings.TrimPrefix(r.URL.Path, "/")

		var additional []string
		if rawAdd := q.Get("x-oss-additional-headers"); rawAdd != "" {
			additional = strings.Split(rawAdd, ";")
			for _, h := range additional {
				// Go 服务端把 Content-Length 放在 r.ContentLength / r.Header["Content-Length"]；
				// 如果是 chunked 传输，r.Header.Get("Content-Length") 为空且 TransferEncoding 非空。
				if len(r.Header.Values(h)) == 0 {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, "MissingAdditionalHeader:"+h)
					return
				}
			}
		}

		gotHeaders := map[string]string{}
		for name, vals := range r.Header {
			if len(vals) > 0 {
				gotHeaders[name] = vals[0]
			}
		}
		at, _ := time.Parse("20060102T150405Z", q.Get("x-oss-date"))
		ttlSec, _ := strconv.ParseInt(q.Get("x-oss-expires"), 10, 64)
		verifyCfg := cfg
		verifyCfg.SecurityToken = q.Get("x-oss-security-token")
		wantQ, _ := url.ParseQuery(signQuery(r.Method, bucket, escapePath(key), verifyCfg, gotHeaders, additional, time.Duration(ttlSec)*time.Second, at))
		if q.Get("x-oss-signature") != wantQ.Get("x-oss-signature") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "SignatureDoesNotMatch")
			return
		}

		body, _ := io.ReadAll(r.Body)
		if rawLen := r.Header.Get("Content-Length"); rawLen != "" {
			wantLen, _ := strconv.Atoi(rawLen)
			if len(body) != wantLen {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, "IncompleteBody")
				return
			}
		}
		if wantMD5 := r.Header.Get("Content-MD5"); wantMD5 != "" {
			sum := md5.Sum(body)
			if base64.StdEncoding.EncodeToString(sum[:]) != wantMD5 {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, "BadDigest")
				return
			}
		}

		mu.Lock()
		defer mu.Unlock()
		objID := bucket + "/" + key
		if r.Method == http.MethodPut && r.Header.Get("x-oss-forbid-overwrite") == "true" {
			if _, exists := stored[objID]; exists {
				w.WriteHeader(http.StatusConflict)
				fmt.Fprint(w, "FileAlreadyExists")
				return
			}
		}
		if r.Method == http.MethodPut {
			stored[objID] = body
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	srvURL, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: toFake{server: srvURL}}
	ctx := context.Background()

	payload := []byte(`{"op":"replace","value":123}`)
	signed, err := Sign(http.MethodPut, cfg, "bkt", "acme/orders/delta-1.dat",
		WithForbidOverwrite(),
		WithContentType("application/json"),
		WithBody(payload),
		WithMeta("path", "/orders"),
		WithMeta("merge-type", "1"),
	)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 篡改固定长度但保留原 Content-MD5 -> 签名里锁了 Content-Length，报 403 SignatureDoesNotMatch
	badLenReq, _ := http.NewRequestWithContext(ctx, signed.Method, signed.URL, strings.NewReader(`{"x":1}`))
	for k, v := range signed.Headers {
		badLenReq.Header.Set(k, v)
	}
	badLenReq.ContentLength = 7
	badLenReq.Header.Set("Content-Length", "7")
	resp, err := client.Do(badLenReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("tampered length status = %d, want 403", resp.StatusCode)
	}

	// 2. 相同长度（28 字节）但篡改了 body 内容 -> 签名通过，Content-MD5 校验拦截，报 400 BadDigest
	sameLenTampered := []byte(`{"op":"replace","value":999}`)
	tamperedReq, err := signed.NewRequest(ctx, bytes.NewReader(sameLenTampered))
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.Do(tamperedReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("tampered body status = %d, want 400 BadDigest", resp.StatusCode)
	}

	// 3. 用未知长度的 io.LimitReader（模拟文件流）通过 NewRequest 发送正确 payload -> 200 OK
	tmp, err := os.CreateTemp(t.TempDir(), "delta-*.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()

	okReq, err := signed.NewRequest(ctx, io.LimitReader(tmp, int64(len(payload))))
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid stream upload status = %d, want 200", resp.StatusCode)
	}

	// 4. 重复上传同一对象 -> x-oss-forbid-overwrite 拦截，报 409 FileAlreadyExists
	dupReq, _ := signed.NewRequest(ctx, bytes.NewReader(payload))
	resp, err = client.Do(dupReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate upload status = %d, want 409", resp.StatusCode)
	}

	// 5. 锁定 0 字节空 body（nil reader）通过 NewRequest 发送 -> 线上携带 Content-Length: 0，返回 200 OK
	emptySigned, err := Sign(http.MethodPut, cfg, "bkt", "acme/orders/empty.dat", WithBody(nil))
	if err != nil {
		t.Fatal(err)
	}
	emptyReq, err := emptySigned.NewRequest(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.Do(emptyReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("empty body upload status = %d, want 200", resp.StatusCode)
	}
}
