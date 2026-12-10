#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;
use Test::More;
use Test::Nginx;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy rewrite/)->plan(2);
$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    server {
        listen 127.0.0.1:8080;
        proxy_redirect_follow on;
        add_header X-Hops $proxy_redirect_follow_redirects always;
        location / {
            proxy_http_version 2;
            proxy_pass http://127.0.0.1:8081;
        }
    }
    server {
        listen 127.0.0.1:8081;
        http2 on;
        absolute_redirect off;
        location = /start { return 302 /end; }
        location = /end { return 200 ok; }
    }
}
EOF
$t->run();
my $response = http_get('/start');
like($response, qr!^HTTP/1\.[01] 302.*?^Location: /end\r?$!msi,
     'HTTP/2 upstream redirect passes through');
like($response, qr/^X-Hops: 0\r?$/mi, 'no HTTP/1 continuation for HTTP/2');
