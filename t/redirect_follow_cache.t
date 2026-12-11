#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;
use Test::More;
use IO::Socket::INET;
use Test::Nginx;

my $t = Test::Nginx->new()->has(qw/http proxy cache rewrite/)->plan(36);
chmod 0755, $t->testdir() or die $!;
$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    proxy_cache_path %%TESTDIR%%/cache keys_zone=follow:1m;
    server {
        listen 127.0.0.1:8080;
        proxy_redirect_follow on;

        proxy_cache follow;
        proxy_cache_key $uri;
        proxy_cache_lock on;
        proxy_cache_use_stale off;
        proxy_cache_valid 200 302 502 1h;
        add_header X-Cache $upstream_cache_status always;
        add_header X-Attempts $upstream_status always;
        add_header X-Upstream-Addr $upstream_addr always;
        location = /bypass {
            proxy_cache_bypass $http_x_bypass;
            proxy_pass http://127.0.0.1:8081/share;
        }
        location = /zero-limit {
            proxy_redirect_follow_max_redirects 0;
            proxy_pass http://127.0.0.1:8081/share;
        }
        location = /ignore-final {
            proxy_ignore_headers Cache-Control;
            proxy_pass http://127.0.0.1:8081/final-private;
        }
        location = /credential {
            proxy_no_cache $http_cookie;
            proxy_pass http://127.0.0.1:8081;
        }
        location = /stopped {
            proxy_redirect_follow_bypass 1;
            proxy_pass http://127.0.0.1:8081/private;
        }
        location = /configured-credential {
            proxy_set_header Authorization "Bearer fixture";
            proxy_pass http://127.0.0.1:8081/credential;
        }
        location / { proxy_pass http://127.0.0.1:8081; }
    }
    server {
        listen 127.0.0.1:8081;
        location = /lock { add_header Cache-Control "public, max-age=60"; return 302 http://127.0.0.1:%%PORT_8084%%/slow; }
        location = /final-short { return 302 http://127.0.0.1:%%PORT_8082%%/one-second; }
        location = /multi { add_header Cache-Control no-store; return 302 http://127.0.0.1:%%PORT_8081%%/cookie; }
        location = /share { add_header Cache-Control "public, max-age=120"; return 301 http://127.0.0.1:%%PORT_8082%%/final; }
        location = /short { add_header Cache-Control "public, max-age=1"; return 302 http://127.0.0.1:%%PORT_8082%%/final; }
        location = /private { add_header Cache-Control "private, max-age=3600"; return 302 http://127.0.0.1:%%PORT_8082%%/final; }
        location = /cookie { add_header Cache-Control "public, max-age=3600"; add_header Set-Cookie a=b; return 302 http://127.0.0.1:%%PORT_8082%%/final; }
        location = /vary { add_header Cache-Control "public, max-age=3600"; add_header Vary "*"; return 302 http://127.0.0.1:%%PORT_8082%%/final; }
        location = /credential { add_header Cache-Control "public, max-age=3600"; return 302 http://127.0.0.1:%%PORT_8082%%/final; }
        location = /final-private { add_header Cache-Control "public, max-age=3600"; return 302 http://127.0.0.1:%%PORT_8082%%/private; }
        location = /final-cookie { return 302 http://127.0.0.1:%%PORT_8082%%/sets-cookie; }
        location = /final-vary { return 302 http://127.0.0.1:%%PORT_8082%%/varies; }
        location = /broken { add_header Cache-Control "public, max-age=3600"; return 302 http://127.0.0.1:%%PORT_8083%%/unused; }
    }
    server {
        listen 127.0.0.1:8082;
        location = /final { add_header X-Fill $http_x_fill; add_header Cache-Control "public, max-age=3600"; return 200 "payload"; }
        location = /sets-cookie { add_header Set-Cookie a=b; return 200 "payload"; }
        location = /varies { add_header Vary "*"; return 200 "payload"; }
        location = /one-second { add_header Cache-Control "public, max-age=2"; return 200 "payload"; }
        location = /private { add_header Cache-Control "no-store"; return 200 "payload"; }
    }
}
EOF
my $count = $t->testdir().'/requests';
$t->run_daemon(sub {
    my $s=IO::Socket::INET->new(LocalAddr=>'127.0.0.1', LocalPort=>port(8084), Listen=>16, ReuseAddr=>1) or die $!;
    while (my $c=$s->accept()) {
        while (defined(my $l=<$c>)) {last if $l eq "\r\n";}
        open my $f, '>>', $count or die $!; print $f "fetch\n"; close $f;
        select undef,undef,undef,0.25;
        print $c "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlock";
        close $c;
    }
});
$t->run();
my $first = http_get('/share');
like($first, qr/X-Cache: MISS/i, 'miss');
like($first, qr/^X-Attempts: 301 : 200\r?$/mi, 'redirect starts a new upstream group');
my $peers = '127.0.0.1:' . port(8081) . ' : 127.0.0.1:' . port(8082);
like($first, qr/^X-Upstream-Addr: \Q$peers\E\r?$/mi, 'upstream addresses match the status groups');
like($first,qr/payload$/,'only final response forwarded');
like(http_get('/share'),qr/X-Cache: HIT/i,'final object cached under original key');
like(http("GET /bypass HTTP/1.0\r\nX-Fill: first\r\n\r\n"), qr/X-Fill: first/i,
     'warm the original key through a redirect');
like(http_get('/bypass'), qr/X-Cache: HIT/i, 'the bypass fixture is warm');
my $bypassed = http("GET /bypass HTTP/1.0\r\nX-Bypass: 1\r\nX-Fill: second\r\n\r\n");
like($bypassed, qr/^X-Cache: BYPASS/im, 'the next hop honors the original cache bypass');
like($bypassed, qr/^X-Fill: second/im, 'bypass fetches the final response from the origin');
like(http_get('/short'),qr/X-Cache: MISS/i,'short freshness cold');
like(http_get('/short'),qr/X-Cache: HIT/i,'short freshness warm');
like(http_get('/final-short'), qr/X-Cache: MISS/i, 'prime a short-lived final response');
like(http_get('/final-short'), qr/X-Cache: HIT/i, 'the short-lived final response was stored');
sleep 3;
like(http_get('/short'), qr/X-Cache: HIT/i, 'intermediate TTL does not shorten final freshness');
like(http_get('/final-short'), qr/X-Cache: (?:EXPIRED|MISS)/i, 'final TTL controls freshness');
for my $p (qw/private cookie vary multi/) {
    http_get('/'.$p); my $got=http_get('/'.$p);
    like($got, qr/X-Cache: HIT.*payload$/is,"$p intermediate headers do not prevent caching the final response");
}
http_get('/final-private');
like(http_get('/final-private'), qr/X-Cache: MISS.*payload$/is, 'final no-store prevents caching');
for my $path (qw/final-cookie final-vary/) {
    http_get('/'.$path);
    like(http_get('/'.$path), qr/X-Cache: MISS.*payload$/is, "$path final headers prevent storage");
}
http_get('/ignore-final');
like(http_get('/ignore-final'), qr/X-Cache: HIT.*payload$/is, 'proxy_ignore_headers also applies to the final response');
my $stopped = http_get('/stopped');
like($stopped, qr!^HTTP/1\.[01] 302!, 'unfollowed redirect is the final response');
like(http_get('/stopped'), qr/X-Cache: MISS/i, 'unfollowed private redirect is not stored');
unlike(http_get('/cookie'), qr/^Set-Cookie:/mi, 'intermediate cookie is not replayed from cache');
like(http_get('/zero-limit'), qr!^HTTP/1\.[01] 502!, 'first hop exceeds the limit');
like(http_get('/zero-limit'), qr/X-Cache: MISS/i,
     'local error on the first hop does not populate the original cache key');
my $q="GET /credential HTTP/1.0\r\nCookie: fixture=1\r\n\r\n";
http($q); like(http($q),qr/X-Cache: MISS.*payload$/is,'explicit proxy_no_cache based on the client cookie is honored');
http_get('/configured-credential');
like(http_get('/configured-credential'),qr/X-Cache: HIT/i,'an origin-only Authorization header does not veto a cacheable final response');
like(http_get('/broken'),qr!^HTTP/1\.[01] 502!,'direct connect failure');
like(http_get('/broken'),qr/X-Cache: MISS/i,'failure is not stored under original key');
unlike($first, qr/^Location:/mi,'intermediate Location not sent');
my @clients=map { http("GET /lock HTTP/1.0\r\n\r\n",start=>1) } 1..5;
my @replies=map { Test::Nginx::http_end($_) } @clients;
is(scalar(grep { /lock$/ } @replies),5,'all lock waiters get final object');
is(scalar(grep { /X-Cache: HIT/i } @replies),4,'waiters hit the original key');
open my $f, '<', $count or die $!; my @calls=<$f>; close $f;
is(scalar(@calls),1,'only one final upstream fetch across redirect');
