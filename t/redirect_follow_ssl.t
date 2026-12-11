#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;
use Test::More;
use Test::Nginx;
use IO::Socket::INET;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy rewrite/)->has_daemon('openssl');
my $d = $t->testdir();
my $dns = port(8994, udp => 1);
system('openssl', 'req', '-x509', '-nodes', '-newkey', 'rsa:2048', '-days', '2',
       '-subj', '/CN=target.test', '-addext', 'subjectAltName=DNS:target.test,DNS:alt.test,DNS:first.test,IP:127.0.0.1,IP:::1',
       '-keyout', "$d/target.key", '-out', "$d/target.crt") == 0 or die 'openssl req';
my $dynamic = $ENV{TEST_NGINX_FOLLOW_DYNAMIC};
my $expr = $ENV{TEST_NGINX_FOLLOW_EXPR};
my $ssl_when = $ENV{TEST_NGINX_FOLLOW_SSL_WHEN};
my $slices = $t->has_module('slice');
my $slice = $ENV{TEST_NGINX_EXT_SLICE} ? 'slice on; slice_size 5;' : 'slice 5;';
$t->write_file('download', '0123456789abcde');
chmod 0755, $d or die $!;
$t->plan(24 + ($slices ? 3 : 0) + ($dynamic ? 5 : 0) + ($expr ? 2 : 0) + ($ssl_when ? 1 : 0));
my $config = <<'EOF';
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    resolver 127.0.0.1:%%PORT_8994_UDP%% ipv6=off;
    log_format ranges '$http_range $ssl_server_name $http_x_metadata $http_x_count';
    %%POOL%%
    %%EXPR%%
    upstream named_rr { server 127.0.0.1:8084; server 127.0.0.1:8085; keepalive 4; }
    upstream named_tls { server 127.0.0.1:8082; keepalive 4; }
    server {
        listen 127.0.0.1:8080;
        proxy_redirect_follow on;
        proxy_ssl_server_name on;

        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $http_x_origin_host;
        proxy_set_header X-Metadata $proxy_redirect_follow_ssl_server_name;
        proxy_set_header X-Count $proxy_redirect_follow_redirects;
        location /override/ { proxy_redirect_follow_ssl_name $arg_tls; proxy_redirect_follow_host app.test; proxy_ssl_verify on; proxy_ssl_trusted_certificate target.crt; proxy_pass http://127.0.0.1:8081/; }
        location /default/ { proxy_ssl_verify on; proxy_ssl_trusted_certificate target.crt; proxy_pass http://127.0.0.1:8081/; }
        location /host/ { proxy_redirect_follow_host alt.test:1234; proxy_ssl_verify on; proxy_ssl_trusted_certificate target.crt; proxy_pass http://127.0.0.1:8081/; }
        location /nosni/ { proxy_ssl_server_name off; proxy_ssl_verify on; proxy_ssl_trusted_certificate target.crt; proxy_pass http://127.0.0.1:8081/; }
        location /relative/ { proxy_ssl_name first.test; proxy_ssl_verify on; proxy_ssl_trusted_certificate target.crt; proxy_pass https://named_tls/; }
        location /rr/ {
            proxy_ssl_name first.test;
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate target.crt;
            proxy_redirect_follow_ssl_name $arg_tls;
            proxy_pass https://named_rr/;
        }
        %%CONDITION%%
        %%SLICES%%
        location /ok/ { proxy_ssl_trusted_certificate target.crt; proxy_ssl_verify on; proxy_pass http://127.0.0.1:8081/; }
        location /mtls/ { proxy_ssl_certificate target.crt; proxy_ssl_certificate_key target.key; proxy_ssl_trusted_certificate target.crt; proxy_ssl_verify off; proxy_pass https://127.0.0.1:8083/; }
        location /untrusted/ { proxy_ssl_verify off; proxy_pass http://127.0.0.1:8081/; }
    }
    server {
        listen 127.0.0.1:8081;
        location = /tls-ranges {
            access_log %%TESTDIR%%/entry.log ranges;
            return 302 https://target.test:%%PORT_8082%%/download;
        }
        location = /dnsmeta { return 302 https://target.test:%%PORT_8082%%/echo; }
        location = /peer { return 302 https://127.0.0.1:%%PORT_8082%%/echo; }
        location = /good { return 301 https://target.test:%%PORT_8082%%/here; }
        location = /bad { return 301 https://wrong.test:%%PORT_8082%%/here; }
    }
    server {
        listen 127.0.0.1:8082 ssl;
        listen 127.0.0.1:8084 ssl;
        listen 127.0.0.1:8085 ssl;
        ssl_certificate target.crt;
        ssl_certificate_key target.key;
        ssl_client_certificate target.crt;
        ssl_verify_client optional;
        absolute_redirect off;
        location = /download { root %%TESTDIR%%; access_log %%TESTDIR%%/ranges.log ranges; }
        location = /echo { return 200 "sni=$ssl_server_name;meta=$http_x_metadata;host=$http_host;hops=$http_x_count;first=$arg_first;connection=$connection"; }
        location = /relative { return 302 /echo?first=$ssl_server_name; }
        location = /rr-start { return 302 /rr-end?p=$server_port; }
        location = /rr-end { return 200 "ports=$arg_p/$server_port;sni=$ssl_server_name;meta=$http_x_metadata;"; }
        location = /identity { return 200 "peer-certificate=$ssl_client_verify"; }
        location / { add_header X-Method $request_method; return 200 "SNI=$ssl_server_name"; }
    }
    server {
        listen 127.0.0.1:8083 ssl;
        ssl_certificate target.crt;
        ssl_certificate_key target.key;
        ssl_client_certificate target.crt;
        ssl_verify_client on;
        return 302 https://target.test:%%PORT_8082%%/identity;
    }
}
EOF
my $slice_loc = $slices ? qq{
    location = /tls-ranges {
        $slice
        proxy_redirect_follow_slice_reuse on;
        proxy_redirect_follow_ssl_name alt.test;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate target.crt;
        proxy_set_header Range \$slice_range;
        proxy_set_header X-Metadata \$proxy_redirect_follow_ssl_server_name;
        proxy_set_header X-Count \$proxy_redirect_follow_redirects;
        proxy_pass http://127.0.0.1:8081;
    }
} : '';
$config =~ s/%%SLICES%%/$slice_loc/;
my $pool = $dynamic ? 'proxy_dynamic_keepalive 8;' : '';
my $condition = $expr ? 'expr alternate str_eq $arg_mode alt;' : '';
my $location = $expr ? 'location /conditional/ { when alternate { proxy_redirect_follow_ssl_name $arg_tls; } proxy_ssl_trusted_certificate target.crt; proxy_ssl_verify on; proxy_pass http://127.0.0.1:8081/; }' : '';
if ($ssl_when) {
    $location .= ' location /rr-off/ { expr next_hop str_eq $proxy_redirect_follow_redirects 1; when next_hop { proxy_ssl_server_name off; } proxy_ssl_server_name on; proxy_ssl_name first.test; proxy_redirect_follow_ssl_name alt.test; proxy_pass https://named_rr/; }';
}
$config =~ s/%%POOL%%/$pool/;
$config =~ s/%%EXPR%%/$condition/;
$config =~ s/%%CONDITION%%/$location/;
$t->write_file_expand('nginx.conf', $config);
$t->run_daemon(sub {
    my $s=IO::Socket::INET->new(LocalAddr=>'127.0.0.1',LocalPort=>$dns,Proto=>'udp') or die $!;
    while (defined $s->recv(my $q,512)) {
        my $i=index($q,"\0",12); next if $i<12;
        my $answer=pack('nnnNnC4',0xc00c,1,1,10,4,127,0,0,1);
        $s->send(substr($q,0,2).pack('nnnnn',0x8180,1,1,0,0).substr($q,12,$i-7).$answer);
    }
});
$t->run();
like(http_get('/ok/good'), qr/SNI=target\.test/, 'direct HTTPS from HTTP verifies and sends target SNI');
like(http("HEAD /ok/good HTTP/1.0\r\n\r\n"), qr/X-Method: HEAD/i, 'HEAD stays HEAD');
like(http_get('/ok/bad'), qr!^HTTP/1\.[01] 502!, 'certificate name mismatch');
like(http_get('/untrusted/good'), qr/SNI=target\.test/, 'proxy_ssl_verify off also applies to next hop');
like(http_get('/mtls/hop'), qr/peer-certificate=SUCCESS/, 'configured proxy client certificate applies to the next target');
like(http_get('/default/peer'), qr!sni=;meta=;host=127\.0\.0\.1:\d+;hops=1;!, 'IP SAN is verified without SNI');
like(http_get('/host/peer'), qr!sni=alt\.test;meta=alt\.test;host=alt\.test:1234;!, 'default TLS name uses the effective Host without port');
like(http_get('/override/peer?tls=target.test'), qr!sni=target\.test;meta=target\.test;host=app\.test;!, 'TLS name can differ from Host');
like(http_get('/override/peer?tls=wrong.test'), qr!^HTTP/1\.[01] 502!, 'explicit TLS name is verified');
like(http_get('/override/peer?tls=127.0.0.2'), qr!^HTTP/1\.[01] 502!, 'an IP absent from the certificate is rejected');
like(http_get('/override/peer?tls=::1'), qr!sni=;meta=;host=app\.test;!, 'IPv6 literal verifies IP SAN without SNI');
like(http_get('/nosni/dnsmeta'), qr/sni=;meta=;host=target\.test:/, 'SNI and its variable are empty when proxy_ssl_server_name is off');
my ($warm) = http_get('/relative/echo') =~ /sni=first\.test;[^\r\n]*;connection=(\d+)/;
ok(defined $warm, 'ordinary request warmed the named TLS pool');
like(http_get('/relative/echo'), qr/sni=first\.test;[^\r\n]*;connection=\Q$warm\E\b/,
     'ordinary HTTPS requests reuse the warmed connection');
my @hops;
for my $name (qw/target.test alt.test/) {
    my $response = http("GET /relative/relative HTTP/1.1\r\nHost: edge.test\r\nX-Origin-Host: $name:443\r\nConnection: close\r\n\r\n");
    my ($id) = $response =~ /sni=\Q$name\E;meta=\Q$name\E;host=\Q$name\E:443;hops=1;first=first\.test;connection=(\d+)/;
    ok(defined $id, "relative TLS hop uses $name and leaves first hop unchanged");
    push @hops, $id;
}
isnt($hops[0], $warm, 'the followed HTTPS hop does not take the warmed connection');
isnt($hops[0], $hops[1], 'different TLS names use different upstream connections');
for my $name (qw/first.test FIRST.TEST alt.test 127.0.0.1/) {
    my $response = http_get("/rr/rr-start?tls=$name");
    if ($name eq 'alt.test') {
        like($response, qr/ports=(\d+)\/\1;sni=alt\.test;meta=alt\.test;/,
             'different SNI connects directly to the selected peer and port');
    } else {
        like($response, qr/ports=(\d+)\/(?!\1;)\d+;/,
             "unchanged or absent SNI ($name) keeps the named round-robin group");
    }
}
my ($same) = http("GET /relative/relative HTTP/1.1\r\nHost: edge.test\r\nX-Origin-Host: first.test\r\nConnection: close\r\n\r\n") =~ /sni=first\.test;[^\r\n]*;connection=(\d+)/;
ok(defined $same, 'same-SNI redirect reached the named TLS peer');
like(http_get('/relative/echo'), qr/sni=first\.test;[^\r\n]*;connection=\Q$same\E\b/,
     'the unchanged-SNI connection is available to ordinary named upstream requests');
if ($ssl_when) {
    like(http_get('/rr-off/rr-start'), qr/ports=(\d+)\/(?!\1;)\d+;sni=[^;]*;meta=;/,
         'when disables SNI on the next hop without detaching from the group');
}
if ($expr) {
    like(http_get('/conditional/peer?mode=alt&tls=alt.test'), qr/sni=alt\.test;meta=alt\.test;/, 'when selects a dynamic TLS name');
    like(http_get('/conditional/peer?mode=no&tls=alt.test'), qr/sni=;meta=;/, 'unmatched when uses the IP default');
}
if ($dynamic) {
    my @relative;
    for my $name (qw/alt.test target.test alt.test/) {
        my $res = http("GET /relative/relative HTTP/1.1\r\nHost: edge.test\r\nX-Origin-Host: $name\r\nConnection: close\r\n\r\n");
        my ($id) = $res =~ /sni=\Q$name\E;[^\r\n]*;connection=(\d+)/;
        push @relative, $id;
    }
    ok(defined $relative[0] && defined $relative[1] && $relative[0] ne $relative[1],
       'relative redirects with different SNI use separate dynamic peers');
    is($relative[2], $relative[0], 'returning to the same SNI reuses its dynamic connection');
    my @ids;
    for my $name (qw/alt.test target.test alt.test/) {
        my $reply = http_get("/override/peer?tls=$name");
        my ($id) = $reply =~ /sni=\Q$name\E;.*?connection=(\d+)/s;
        push @ids, $id;
    }
    ok(!grep(!defined, @ids), 'each pooled response reports the requested TLS name');
    isnt($ids[0], $ids[1], 'different TLS names use different dynamic connections');
    is($ids[0], $ids[2], 'the same TLS name can reuse its dynamic connection');
}

if ($slices) {
    like(http_get('/tls-ranges'), qr/0123456789abcde$/, 'verified HTTPS target serves all slices');
    is(scalar(split /\n/, $t->read_file('entry.log')), 1, 'one live redirect to the DNS target');
    my @log = split /\n/, $t->read_file('ranges.log');
    is_deeply(\@log, [map { "$_ alt.test alt.test 1" } qw/bytes=0-4 bytes=5-9 bytes=10-14/],
              'all slices send the selected SNI and rebuild their per-request metadata');
}
