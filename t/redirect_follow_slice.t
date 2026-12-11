#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;
use Test::More;
use Test::Nginx;

my $t=Test::Nginx->new()->has(qw/http proxy slice rewrite cache/)->plan(10);
chmod 0755, $t->testdir() or die $!;
$t->write_file('target', '0123456789abcdefghijklmnopqrstuvwxyz');
my $slice = $ENV{TEST_NGINX_EXT_SLICE} ? 'slice on; slice_size 5;' : 'slice 5;';
my $config = <<'EOF';
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    proxy_cache_path %%TESTDIR%%/cache keys_zone=slices:1m;
    log_subrequest on;
    server {
        listen 127.0.0.1:8080;
        %%SLICE%%
        proxy_set_header Range $slice_range;
        proxy_redirect_follow on;

        location /cached {
            proxy_cache slices;
            proxy_cache_key "$uri:$slice_range";
            proxy_cache_valid 206 10m;
            proxy_cache_lock on;
            add_header X-Cache $upstream_cache_status;
            proxy_pass http://127.0.0.1:8081;
        }
        location / { proxy_pass http://127.0.0.1:8081; }
    }
    server {
        listen 127.0.0.1:8081;
        location / { return 302 http://127.0.0.1:%%PORT_8082%%/target; }
        location = /changed { if ($http_range != "bytes=0-4") { return 302 http://127.0.0.1:%%PORT_8082%%/other; } return 302 http://127.0.0.1:%%PORT_8082%%/target; }
        location = /weak { return 302 http://127.0.0.1:%%PORT_8082%%/weak; }
    }
    server {
        listen 127.0.0.1:8082;
        location = /target { root %%TESTDIR%%; }
        location = /other { alias %%TESTDIR%%/target; }
        location = /weak { etag off; alias %%TESTDIR%%/target; }
    }
}
EOF
$config =~ s/%%SLICE%%/$slice/;
$t->write_file_expand('nginx.conf', $config);
$t->run();
like(http_get('/good'), qr/0123456789abcdefghijklmnopqrstuvwxyz$/,'all slice ranges sent to final target');
like(http("GET /good HTTP/1.0\r\nRange: bytes=3-9\r\n\r\n"), qr/3456789$/,'client range across slices');
like(http_get('/weak'), qr/0123456789abcdefghijklmnopqrstuvwxyz$/,'missing ETag uses native slice rules');
like(http_get('/changed'), qr/0123456789abcdefghijklmnopqrstuvwxyz$/,'changing final URI alone does not invalidate a slice');
like(http_get('/good'), qr/0123456789abcdefghijklmnopqrstuvwxyz$/,'another request has independent chain state');
my $warm = http("GET /cached HTTP/1.0\r\nRange: bytes=0-4\r\n\r\n");
like($warm, qr/01234$/, 'prime the first cache slice');
like($warm, qr/X-Cache: MISS/i, 'first slice initially missed');
my $mix = http("GET /cached HTTP/1.0\r\nRange: bytes=0-9\r\n\r\n");
like($mix, qr/X-Cache: HIT/i, 'first slice served from cache');
like($mix, qr/0123456789$/, 'cached first slice joined with newly followed second slice');
like(http("GET /cached HTTP/1.0\r\nRange: bytes=5-9\r\n\r\n"), qr/X-Cache: HIT.*56789$/is, 'second slice now hits its original cache key');
