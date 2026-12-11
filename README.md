# ngx_http_proxy_redirect_follow_module

Follows live HTTP upstream redirects inside a `proxy_pass` request. The client URI and cache key remain unchanged. Requires the HTTP proxy filter framework. A dynamic connection pool is optional.

## Example

```nginx
location /downloads/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_redirect_follow on;
}
```

If the origin redirects `/downloads/latest` to `/downloads/release.tar.gz`, nginx returns the file to the client at `/downloads/latest`.

## Directives

### proxy_redirect_follow

**Syntax:** `proxy_redirect_follow on | off;`\
**Default:** `proxy_redirect_follow off;`\
**Context:** `http`, `server`, `location`, `when`

Enables following redirects. Relative references use the preceding upstream route and request URI. HTTP and HTTPS URLs use the specified destination and the location’s resolver. A network-path reference inherits the scheme. Unix socket URLs and unsupported schemes are not followed.

### proxy_redirect_follow_preserve_method

**Syntax:** `proxy_redirect_follow_preserve_method on | off;`\
**Default:** `proxy_redirect_follow_preserve_method off;`\
**Context:** `http`, `server`, `location`, `when`

Preserves the upstream request method when following a redirect. By default, 301 and 302 change POST to GET; 303 changes any method other than GET or HEAD to GET. Changing the method to GET discards the request body.

### proxy_redirect_follow_bypass

**Syntax:** `proxy_redirect_follow_bypass string ...;`\
**Default:** —\
**Context:** `http`, `server`, `location`

Disables following the current redirect if any parameter is nonempty and is not `0`. Parameters can contain variables.

### proxy_redirect_follow_statuses

**Syntax:** `proxy_redirect_follow_statuses code ...;`\
**Default:** `proxy_redirect_follow_statuses 301 302 307 308;`\
**Context:** `http`, `server`, `location`, `when`

Sets the response codes eligible for following. Each parameter must be a literal status code from 300 to 599.

### proxy_redirect_follow_location

**Syntax:** `proxy_redirect_follow_location uri;`\
**Default:** the upstream `Location` response header\
**Context:** `http`, `server`, `location`, `when`

Sets the target instead of the upstream Location header. The value can contain variables. An empty or invalid target leaves the response unchanged.

### proxy_redirect_follow_host

**Syntax:** `proxy_redirect_follow_host host;`\
**Default:** the original request Host for a relative reference; the target authority for an absolute URL\
**Context:** `http`, `server`, `location`, `when`

Sets the outgoing Host header. The value can contain variables. After a change of host, a relative reference keeps the current hop’s Host. An explicit port in the target authority is preserved.

### proxy_redirect_follow_ssl_name

**Syntax:** `proxy_redirect_follow_ssl_name name;`\
**Default:** the host name of the followed request, without the port\
**Context:** `http`, `server`, `location`, `when`

Sets the name used for certificate verification and, when `proxy_ssl_server_name` is on, SNI on followed HTTPS requests. The value can contain variables. An IP literal is used for verification without sending SNI.

### proxy_redirect_follow_max_redirects

**Syntax:** `proxy_redirect_follow_max_redirects number;`\
**Default:** `proxy_redirect_follow_max_redirects 5;`\
**Context:** `http`, `server`, `location`, `when`

Sets the maximum number of followed redirects per upstream request. The value can contain variables. A matching redirect exceeding the limit returns 502.

### proxy_redirect_follow_slice_reuse

**Syntax:** `proxy_redirect_follow_slice_reuse on | off;`\
**Default:** `proxy_redirect_follow_slice_reuse off;`\
**Context:** `http`, `server`, `location`

Reuses the redirect target for subsequent slices of the same GET request. Each slice checks its own cache key first. The first slice to follow a redirect and receive a 206 supplies the route for later cache misses. Enable this only when the target is valid for all byte ranges. Requires the HTTP slice module.

## Variables

- `$proxy_redirect_follow_redirects` — number of redirects followed by this upstream request. Starts at zero. A slice that reuses a target inherits the hop count; `$upstream_status` records only the responses that slice actually received.
- `$proxy_redirect_follow_location` — last accepted Location value after applying `proxy_redirect_follow_location`. A relative reference stays relative.
- `$proxy_redirect_follow_host` — Host selected for the followed request, including an explicit port.
- `$proxy_redirect_follow_ssl_server_name` — DNS name selected for SNI on the followed HTTPS request. Empty for HTTP, IP literals, or when SNI is disabled.

The target variables are empty before the first redirect. They are available when the next upstream request headers are built. Use `volatile` for a map that reads them on multiple hops.

## Proxy behavior

The initial request uses the location’s `proxy_ssl_name`. Other `proxy_ssl_*` settings and proxy timeouts also apply to followed requests. Relative redirects keep the named upstream unless the next request sends a different SNI. In that case, the next hop connects directly to the address and port of the peer that returned the redirect. A followed request can replay a buffered body or rebuild one configured with `proxy_set_body`. An unbuffered client body does not prevent following if the next request discards it; a redirect that would require replaying it is passed through. Upgraded connections and HTTP/2 upstream requests are not followed. Cross-origin redirects remove Authorization, Proxy-Authorization and Cookie from the rebuilt request. Configure header controls for any deployment-specific headers. Only enable following for upstreams trusted to choose destinations reachable by the proxy.

A cache miss follows the redirect using the original cache key and lock. For slice caching, include `$slice_range` in the cache key, send it as the upstream Range, and configure caching of 206. The slice filter handles range and representation consistency for both cached and newly fetched slices.

## Build and test

Use a core that provides the `ngx_http_upstream_create_next()` API. Apply the proxy filter framework patches, then configure both static modules. Place request filters that sign the outgoing URI before this addon in the configure arguments. The `when` context requires `ngx_expr_module`.

```sh
bash "$proxy_filter/util/apply-nginx-patches.sh" "$nginx"
cd "$nginx"
./configure --with-http_ssl_module --with-http_slice_module \
    --add-module="$proxy_filter" --add-module="$redirect_follow"
make
TEST_NGINX_BINARY="$PWD/objs/nginx" NGINX_TESTS="$nginx_tests" sh "$redirect_follow/util/test"
```

## License

[BSD 2-Clause](LICENSE).
