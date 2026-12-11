#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;

use Test::More;
use Test::Nginx;

my $t = Test::Nginx->new()->has(qw/http proxy slice rewrite/);
my $cache = $t->has_module('cache');
$t->plan(19 + ($cache ? 14 : 0));
chmod 0755, $t->testdir() or die $!;
$t->write_file('file', '0123456789abcde');
my $slice = $ENV{TEST_NGINX_EXT_SLICE} ? 'slice on; slice_size 5;' : 'slice 5;';
my $conf = <<'EOF';
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    %%CACHE_PATH%%
    log_subrequest on;
    log_format attempts '$uri $upstream_status';
    map $slice_range $skip_middle { volatile; default 0; bytes=5-9 1; }
    log_format entry '$uri $http_range';
    log_format target '$uri $http_range $http_x_hops $http_cookie $http_x_route';
    upstream group { server 127.0.0.1:8081; }
    server {
        listen 127.0.0.1:8080;
        access_log %%TESTDIR%%/attempts.log attempts;
        %%SLICE%%
        proxy_set_header Range $slice_range;
        proxy_set_header X-Hops $proxy_redirect_follow_redirects;
        proxy_set_header X-Route $proxy_redirect_follow_host;
        proxy_redirect_follow on;
        proxy_redirect_follow_slice_reuse on;
        location / { proxy_pass http://group; }
        location = /range-bypass {
            proxy_redirect_follow_bypass $skip_middle;
            proxy_pass http://group;
        }
        location /independent {
            proxy_redirect_follow_slice_reuse off;
            proxy_pass http://group;
        }
        %%CACHE_LOCATION%%
    }
    server {
        listen 127.0.0.1:8081;
        access_log %%TESTDIR%%/entry.log entry;
        absolute_redirect off;
        location = /late { return 302 http://127.0.0.1:%%PORT_8082%%/stage; }
        location = /range-bypass {
            if ($http_range != bytes=5-9) { return 302 http://127.0.0.1:%%PORT_8082%%/file; }
            alias %%TESTDIR%%/file;
        }
        location = /relative { return 302 /group-file; }
        location = /group-file { alias %%TESTDIR%%/file; }
        location = /cache-private {
            add_header Cache-Control no-store;
            return 302 http://127.0.0.1:%%PORT_8082%%/file;
        }
        location = /chain { return 301 /middle; }
        location / { return 302 http://127.0.0.1:%%PORT_8082%%/file; }
    }
    server {
        listen 127.0.0.1:8082;
        access_log %%TESTDIR%%/target.log target;
        absolute_redirect off;
        location = /final { alias %%TESTDIR%%/file; }
        location = /stage {
            if ($http_range = bytes=5-9) { return 307 /final; }
            alias %%TESTDIR%%/file;
        }
        location / { root %%TESTDIR%%; }
    }
}
EOF
my $cache_path = $cache ? 'proxy_cache_path %%TESTDIR%%/cache keys_zone=slices:1m;' : '';
my $cache_location = $cache ? <<'EOF' : '';
        location /cache {
            proxy_cache slices;
            proxy_cache_key "$uri:$slice_range";
            proxy_cache_valid 206 10m;
            proxy_cache_bypass $http_x_bypass;
            proxy_no_cache $http_cookie;
            add_header X-Cache $upstream_cache_status;
            proxy_pass http://group;
        }
EOF
$conf =~ s/%%CACHE_PATH%%/$cache_path/;
$conf =~ s/%%CACHE_LOCATION%%/$cache_location/;
$conf =~ s/%%SLICE%%/$slice/;
$t->write_file_expand('nginx.conf', $conf);
$t->run();

sub entries {
    my ($t, $url) = @_;
    my $log = $t->read_file('entry.log');
    return [$log =~ m{^\Q$url\E ([^\n]+)}mg];
}

sub fetch {
    my ($url, $range, $headers) = @_;
    return http("GET $url HTTP/1.0\r\nRange: bytes=$range\r\n"
                . ($headers // '') . "\r\n");
}

like(http_get('/chain'), qr/0123456789abcde$/, 'whole file over two redirects');
is_deeply(entries($t, '/chain'), ['bytes=0-4'], 'visit the entry once');
is_deeply(entries($t, '/middle'), ['bytes=0-4'], 'visit the second hop once');
my $host = '127.0.0.1:' . port(8082);
my @ranges = qw/bytes=0-4 bytes=5-9 bytes=10-14/;
my @target = split /\n/, $t->read_file('target.log');
is_deeply(\@target, [map { "/file $_ 2 - $host" } @ranges],
          'each range rebuilds its headers with the inherited count and host');
like(http_get('/chain'), qr/0123456789abcde$/, 'second download completes');
is_deeply(entries($t, '/chain'), [('bytes=0-4') x 2], 'no reuse between clients');
like(http_get('/relative'), qr/0123456789abcde$/, 'relative redirect through named upstream');
is_deeply(entries($t, '/relative'), ['bytes=0-4'], 'one relative redirect');
is_deeply(entries($t, '/group-file'), \@ranges, 'named upstream serves each range');
like(http_get('/independent'), qr/0123456789abcde$/, 'location disables inherited reuse');
is_deeply(entries($t, '/independent'), \@ranges, 'independent slices visit original entry');

if ($cache) {
    like(fetch('/cache', '0-4'), qr/X-Cache: MISS.*01234$/is, 'prime first slice only');
    like(fetch('/cache', '0-14'), qr/X-Cache: HIT.*0123456789abcde$/is, 'warm first slice joined with cold later slices');
    is_deeply(entries($t, '/cache'), [@ranges[0, 1]], 'first real miss learns the route for later misses');
    like(fetch('/cache', '10-14'), qr/X-Cache: HIT.*abcde$/is, 'direct slice stored under original key');
    like(fetch('/cache', '0-14', "X-Bypass: 1\r\n"), qr/X-Cache: BYPASS.*0123456789abcde$/is, 'bypass stays in force');
    is_deeply(entries($t, '/cache'), [@ranges[0, 1, 0]], 'bypassed download learns a fresh route');
    like(fetch('/cache-private', '0-14'), qr/0123456789abcde$/, 'no-store redirect still serves all ranges');
    is_deeply(entries($t, '/cache-private'), ['bytes=0-4'], 'no-store permits reuse within one download');
    like(fetch('/cache-private', '5-9'), qr/X-Cache: HIT.*56789$/is, 'intermediate no-store does not prevent caching the final slice');
    like(fetch('/cache-secret', '0-14', "Cookie: source=one\r\n"), qr/0123456789abcde$/, 'credentialed download completes');
    unlike($t->read_file('target.log'), qr/source=one/, 'cross-origin cookie stays stripped on all ranges');
    is_deeply(entries($t, '/cache-secret'), ['bytes=0-4'], 'credentialed request follows once');
    like(fetch('/cache-secret', '5-9'), qr/X-Cache: MISS.*56789$/is, 'credentialed fill cannot leak into another request');
    is_deeply(entries($t, '/cache-secret'), [@ranges[0, 1]], 'new client starts at the entry');
}

like(http_get('/late'), qr/0123456789abcde$/, 'a reused endpoint may redirect again');
is_deeply(entries($t, '/late'), ['bytes=0-4'], 'a later live redirect does not restart the chain');
my $attempts = $t->read_file('attempts.log');
like($attempts, qr{^/chain 301 : 302 : 206$}m, 'original slice logs the live redirect chain');
like($attempts, qr{^/chain 206$}m, 'direct slice logs only its own response');
like($attempts, qr{^/late 307 : 206$}m, 'later slice logs its own new redirect');
like($t->read_file('target.log'), qr{^/final bytes=10-14 2 - \Q$host\E$}m,
     'next slice uses the new target and inherited redirect count');

like(http_get('/range-bypass'), qr/0123456789abcde$/, 'range-specific bypass evaluated for a reused route');
is_deeply(entries($t, '/range-bypass'), [@ranges[0, 1]], 'bypassed middle slice goes back to the original entry');
