#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;
use Test::More;
use Test::Nginx;

plan skip_all => 'requires expr' unless $ENV{TEST_NGINX_FOLLOW_EXPR};
my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(8);
$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    expr enabled str_eq $arg_on yes;
    map $proxy_redirect_follow_redirects $upstream_selector {
        volatile;
        0 first;
        default followed;
    }
    server {
        listen 127.0.0.1:8080;
        add_header X-Follow $proxy_redirect_follow_redirects always;
        add_header X-Target-Used $proxy_redirect_follow_location always;
        proxy_set_header X-Selector $upstream_selector;
        when enabled {
            proxy_redirect_follow on;
            proxy_redirect_follow_statuses 404 502;
            proxy_redirect_follow_host $arg_name;
            proxy_redirect_follow_max_redirects $arg_n;
            proxy_redirect_follow_location $upstream_http_x_target;
        }
        proxy_redirect_follow off;
        proxy_redirect_follow_statuses 308;
        location = /method {
            proxy_redirect_follow on;
            proxy_redirect_follow_statuses 302;
            proxy_redirect_follow_location $upstream_http_location;
            proxy_redirect_follow_host example.test;
            proxy_redirect_follow_max_redirects 2;
            when enabled { proxy_redirect_follow_preserve_method on; }
            proxy_pass http://127.0.0.1:8081;
        }
        location / { proxy_pass http://127.0.0.1:8081; }
    }
    server {
        listen 127.0.0.1:8081;
        absolute_redirect off;
        location = /method { return 302 /echo-method; }
        location = /echo-method { return 200 $request_method; }
        location = /missing { add_header X-Target /done always; return 404; }
        location = /denied { add_header X-Target /done always; return 403; }
        location = /done { return 200 "$http_host:$http_x_selector"; }
    }
}
EOF
$t->run();
my $res = http_get('/missing?on=yes&name=other.test&n=2');
like($res, qr/other\.test:followed$/, 'all conditional values drive the new upstream request');
like($res, qr/X-Follow: 1/i, 'final response records a follow');
like($res, qr!X-Target-Used: /done\r?$!mi, 'publishes the accepted location override');
like(http_get('/missing?on=no'), qr/^HTTP\/1\.[01] 404.*X-Follow: 0/is, 'disabled request never sets the flag');
like(http_get('/denied?on=yes&name=x&n=2'), qr/^HTTP\/1\.[01] 403/, 'conditional list does not match');
like(http_get('/missing?on=yes&name=x&n=0'), qr/^HTTP\/1\.[01] 502/, 'conditional hop budget enforced');

like(http("POST /method?on=yes HTTP/1.0\r\nContent-Length: 0\r\n\r\n"),
     qr/POST$/, 'when preserves the upstream method');
like(http("POST /method HTTP/1.0\r\nContent-Length: 0\r\n\r\n"),
     qr/GET$/, 'unmatched preserve_method uses the default');
