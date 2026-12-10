#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;
use Test::More;
use Test::Nginx;

my $dynamic = $ENV{TEST_NGINX_FOLLOW_DYNAMIC};
my $filter = $ENV{TEST_NGINX_FOLLOW_FILTER};
plan skip_all => 'requires the optional transport or test request filter'
    unless $dynamic || $filter;
my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(2 + ($dynamic ? 3 : 0) + ($filter ? 2 : 0));
my $config = <<'EOF';
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    %%POOL%%
    upstream named_http { server 127.0.0.1:8082; keepalive 4; }
    server {
        listen 127.0.0.1:8080;
        proxy_redirect_follow on;
        proxy_http_version 1.1;

        location /named/ {
            proxy_set_header Connection "";
            proxy_pass http://named_http/;
        }
        location / { %%FILTER%% proxy_pass http://127.0.0.1:8081/base/; }
    }
    server {
        listen 127.0.0.1:8081;
        absolute_redirect off;
        location = /base/relative { return 302 rebuilt?q=1; }
        location = /base/rebuilt { return 200 "wire=$request_uri;filter=$http_x_proxy_filter_original_uri"; }
        location = /base/direct { return 302 http://127.0.0.1:%%PORT_8082%%/peer; }
    }
    server {
        listen 127.0.0.1:8082;
        absolute_redirect off;
        location = /start { return 302 /peer; }
        location / { return 200 "peer=$connection;requests=$connection_requests;filter=$http_x_proxy_filter_first"; }
    }
}
EOF
my $pool = $dynamic ? 'proxy_dynamic_keepalive 8;' : '';
my $hook = $filter ? 'proxy_filter_test on;' : '';
$config =~ s/%%POOL%%/$pool/;
$config =~ s/%%FILTER%%/$hook/;
$t->write_file_expand('nginx.conf', $config);
$t->run();
my ($followed) = http_get('/named/start') =~ /peer=(\d+);requests=1;/;
ok(defined $followed, 'plain HTTP redirect reaches the named upstream');
like(http_get('/named/peer'), qr/peer=\Q$followed\E;requests=2;/,
     'the followed HTTP connection is returned to the named pool');
if ($dynamic) {
    my ($p1,$n1)=http_get('/direct') =~ /peer=(\d+);requests=(\d+)/;
    my ($p2,$n2)=http_get('/direct') =~ /peer=(\d+);requests=(\d+)/;
    ok(defined $p1 && defined $p2, 'both absolute redirects reached target');
    is($p1,$p2,'shared TCP connection with optional pool enabled');
    is("$n1/$n2",'1/2','origin confirms request reuse');
}
if ($filter) {
    like(http_get('/relative'), qr!wire=/base/rebuilt\?q=1;filter=/base/rebuilt\?q=1!, 'filter sees exactly the sent relative target');
    like(http_get('/direct'),qr/;filter=.+$/, 'direct requests also run the configured request filters');
}
