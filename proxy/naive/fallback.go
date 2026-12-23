// fallback.go:没有通过认证的请求看到的伪装站。
package naive

import (
	"context"
	gotls "crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"

	"github.com/xtls/xray-core/common/errors"
)

// newDecoy 构造伪装站。没配回落时就是 net/http 的「404 page not found」:Go 写的服务和反向代理
// (Traefik 等)没有匹配到路由时都是这个响应,与本入站的 TLS、HTTP/2 特征也对得上。
// 不自带一个写死的欢迎页:所有部署都一样的页面,本身就是扫描特征。
func newDecoy(config *Fallback) (http.Handler, error) {
	if config == nil {
		return http.NotFoundHandler(), nil
	}
	target, err := url.Parse(config.Url)
	if err != nil {
		return nil, errors.New("naive: invalid fallback url").Base(err)
	}
	if (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil, errors.New("naive: fallback url must be http:// or https://: ", config.Url)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true // 原样转发,不替客户端加 Accept-Encoding 再解压
	if config.Insecure {
		transport.TLSClientConfig = &gotls.Config{InsecureSkipVerify: true}
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			if !config.RewriteHost {
				r.Out.Host = r.In.Host
			}
			if config.XForwarded {
				r.SetXForwarded()
			}
			for _, key := range []string{headerPadding, headerPaddingTypeRequest, "Fastopen"} {
				r.Out.Header.Del(key)
			}
			if r.Out.Method == http.MethodConnect {
				r.Out.Method = connectPlaceholder
			}
		},
		Transport:     decoyTransport{transport},
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				errors.LogWarningInner(context.Background(), err, "naive: fallback site unreachable")
			}
			w.WriteHeader(http.StatusBadGateway)
		},
		ModifyResponse: func(r *http.Response) error {
			if r.Request.Method == http.MethodConnect && r.StatusCode/100 == 2 {
				// 有的站对任何方法都回 200;CONNECT 收到 200 在探测者眼里就是一个开放代理。
				_ = r.Body.Close()
				r.Body = http.NoBody
				r.StatusCode = http.StatusMethodNotAllowed
				r.Header = http.Header{"Allow": {"GET, HEAD"}, "Content-Length": {"0"}}
			}
			return nil
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			// CONNECT 后面的不是请求体,不能当请求体转发(也永远等不到它结束)。
			r = r.Clone(r.Context())
			r.Body, r.ContentLength = http.NoBody, 0
		}
		proxy.ServeHTTP(w, r)
	}), nil
}

// connectPlaceholder 代替 CONNECT 通过 ReverseProxy:Go 1.27.2 起它见到 CONNECT 就直接报错,伪装站收不到,
// 探测者会看到 502。空方法不会与真的请求混淆,http.Server 和 HTTP/2 那边都不接受空方法。
const connectPlaceholder = ""

// decoyTransport 发往伪装站之前把方法换回 CONNECT,伪装站怎么回应就照样转回去。
type decoyTransport struct{ http.RoundTripper }

func (t decoyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == connectPlaceholder {
		r = r.WithContext(r.Context()) // 浅拷贝,不改调用方的请求
		r.Method = http.MethodConnect
	}
	return t.RoundTripper.RoundTrip(r)
}
