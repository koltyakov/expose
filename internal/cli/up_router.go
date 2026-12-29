package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/koltyakov/expose/internal/netutil"
)

const (
	upRouterShutdownTimeout      = 5 * time.Second
	upRouterReadHeaderTimeout    = 10 * time.Second
	upRouterProxyBufferSize      = 32 * 1024
	upRouterProxyIdleConnTimeout = 90 * time.Second
	upRoutePublicPathHeader      = "X-Expose-Public-Path"
	upRouteMountPrefixHeader     = "X-Expose-Mount-Prefix"
)

type upLocalRoute struct {
	Name        string
	Subdomain   string
	PathPrefix  string
	StripPrefix bool
	LocalPort   int
	StaticDir   string
	// Redirect routes answer locally instead of proxying to LocalPort.
	Redirect         string
	RedirectStatus   int
	RedirectDropPath bool
	proxy            *httputil.ReverseProxy
	redirect         *url.URL
}

func (r upLocalRoute) IsRedirect() bool {
	return strings.TrimSpace(r.Redirect) != ""
}

type upLocalRouter struct {
	ln     net.Listener
	server *http.Server
	routes []upLocalRoute
	log    *slog.Logger
	tr     *http.Transport
}

func startUpLocalRouter(ctx context.Context, routes []upLocalRoute, log *slog.Logger) (*upLocalRouter, int, error) {
	if len(routes) == 0 {
		return nil, 0, errors.New("no routes configured")
	}
	transport := newUpRouterTransport(len(routes))
	compiled := make([]upLocalRoute, 0, len(routes))
	for _, r := range routes {
		if r.IsRedirect() {
			target, err := parseUpRedirectTarget(r.Redirect)
			if err != nil {
				return nil, 0, fmt.Errorf("redirect for %s: %w", r.Name, err)
			}
			if r.RedirectStatus == 0 {
				r.RedirectStatus = upRedirectDefaultStatus
			}
			if !isUpRedirectStatus(r.RedirectStatus) {
				return nil, 0, fmt.Errorf("redirect for %s: invalid status %d", r.Name, r.RedirectStatus)
			}
			r.redirect = target
			compiled = append(compiled, r)
			continue
		}
		target, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", r.LocalPort))
		if err != nil {
			return nil, 0, fmt.Errorf("build target for %s: %w", r.Name, err)
		}
		routeCopy := r
		stripPrefix := ""
		if r.StripPrefix && r.PathPrefix != "/" {
			stripPrefix = r.PathPrefix
		}
		proxy := &httputil.ReverseProxy{
			Rewrite: func(preq *httputil.ProxyRequest) {
				preq.SetURL(target)
				preq.Out.Host = preq.In.Host
				// SetXForwarded supplies defaults for direct loopback calls.
				// Restore the values resolved by the public server when this
				// request came through the tunnel.
				preq.SetXForwarded()
				for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
					if value := preq.In.Header.Get(name); value != "" {
						preq.Out.Header.Set(name, value)
					}
				}
				preq.Out.Header.Set(upRoutePublicPathHeader, preq.In.URL.Path)
				if stripPrefix != "" {
					preq.Out.Header.Set(upRouteMountPrefixHeader, stripPrefix)
				} else {
					preq.Out.Header.Del(upRouteMountPrefixHeader)
				}
				preq.Out.URL.Path, preq.Out.URL.RawPath = netutil.ForwardPath(target, preq.In.URL, stripPrefix)
			},
			Transport:  transport,
			BufferPool: upRouterProxyBufferPool,
		}
		proxy.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
			if log != nil {
				log.Warn("local route proxy error", "route", routeCopy.Name, "path_prefix", routeCopy.PathPrefix, "upstream_port", routeCopy.LocalPort, "err", err)
			}
			http.Error(w, "local upstream unavailable", http.StatusBadGateway)
		}
		routeCopy.proxy = proxy
		compiled = append(compiled, routeCopy)
	}

	sort.SliceStable(compiled, func(i, j int) bool {
		if len(compiled[i].PathPrefix) == len(compiled[j].PathPrefix) {
			return compiled[i].Name < compiled[j].Name
		}
		return len(compiled[i].PathPrefix) > len(compiled[j].PathPrefix)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, 0, err
	}

	rt := &upLocalRouter{
		ln:     ln,
		routes: compiled,
		log:    log,
		tr:     transport,
	}
	rt.server = &http.Server{Handler: rt, ReadHeaderTimeout: upRouterReadHeaderTimeout}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), upRouterShutdownTimeout)
		defer cancel()
		_ = rt.server.Shutdown(shutdownCtx)
	}()
	go func() {
		defer transport.CloseIdleConnections()
		if err := rt.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && log != nil {
			log.Error("up local router stopped", "err", err)
		}
	}()

	addr, _ := ln.Addr().(*net.TCPAddr)
	if addr == nil {
		return rt, 0, nil
	}
	return rt, addr.Port, nil
}

func (r *upLocalRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if r == nil || len(r.routes) == 0 {
		http.Error(w, "no local routes configured", http.StatusServiceUnavailable)
		return
	}
	path := req.URL.Path
	if path == "" {
		path = "/"
	}
	for _, route := range r.routes {
		if upPathPrefixMatches(route.PathPrefix, path) {
			if route.redirect != nil {
				serveUpRedirect(w, req, route)
				return
			}
			// Without this, net/http closes the request body once the response
			// starts, which cuts off an application that still reads it.
			_ = http.NewResponseController(w).EnableFullDuplex()
			route.proxy.ServeHTTP(w, req)
			return
		}
	}
	http.NotFound(w, req)
}

func upPathPrefixMatches(prefix, path string) bool {
	if prefix == "" || prefix == "/" {
		return true
	}
	if path == prefix {
		return true
	}
	return strings.HasPrefix(path, prefix+"/")
}

func newUpRouterTransport(routeCount int) *http.Transport {
	base, _ := http.DefaultTransport.(*http.Transport)
	tr := base.Clone()
	// Forward the caller's coding negotiation and upstream representation unchanged.
	tr.DisableCompression = true
	maxPerHost := max(16, routeCount*8)
	tr.MaxIdleConns = maxPerHost
	tr.MaxIdleConnsPerHost = maxPerHost
	tr.MaxConnsPerHost = maxPerHost
	tr.IdleConnTimeout = upRouterProxyIdleConnTimeout
	// The tunnel client in front of this router bounds header waits by the
	// server's request timeout. A fixed timeout here would silently cap it.
	tr.ResponseHeaderTimeout = 0
	netutil.BoundLocalWriteBuffer(tr)
	return tr
}

type upRouterBufferPoolType struct {
	pool sync.Pool
}

var upRouterProxyBufferPool = &upRouterBufferPoolType{
	pool: sync.Pool{
		New: func() any {
			buf := make([]byte, upRouterProxyBufferSize)
			return &buf
		},
	},
}

func (p *upRouterBufferPoolType) Get() []byte {
	buf := p.pool.Get().(*[]byte)
	return (*buf)[:upRouterProxyBufferSize]
}

func (p *upRouterBufferPoolType) Put(buf []byte) {
	if cap(buf) < upRouterProxyBufferSize {
		return
	}
	buf = buf[:upRouterProxyBufferSize]
	p.pool.Put(&buf)
}
