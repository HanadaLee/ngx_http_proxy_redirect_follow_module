#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;
use Test::More;
use Test::Nginx;
use IO::Socket::INET;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(19);
$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    server {
        listen 127.0.0.1:8080;
        proxy_redirect_follow on;
        proxy_redirect_follow_statuses 301 302 303 307 308;
        proxy_set_header X-Follow $proxy_redirect_follow_redirects;
        proxy_redirect_follow_bypass $arg_skip $upstream_http_x_stop;
        location /keep/ {
            proxy_redirect_follow_preserve_method on;
            proxy_pass http://127.0.0.1:8081/;
        }
        location /replace/ {
            proxy_set_body "payload-$proxy_redirect_follow_redirects";
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:8081/;
        }
        location /actual/ {
            proxy_method PUT;
            proxy_redirect_follow_preserve_method on;
            proxy_pass http://127.0.0.1:8081/;
        }
        location /stream/ {
            proxy_request_buffering off;
            proxy_http_version 1.1;
            proxy_pass http://127.0.0.1:8081/;
        }
        location / { proxy_pass http://127.0.0.1:8081; }
    }
    server {
        listen 127.0.0.1:8081;
        location / { return 307 http://127.0.0.1:%%PORT_8082%%/echo; }
        location = /first { absolute_redirect off; return 302 /last; }
        location = /last {
            add_header X-Stop 1 always;
            return 307 http://127.0.0.1:%%PORT_8082%%/echo;
        }
        location = /302 { return 302 http://127.0.0.1:%%PORT_8082%%/echo; }
        location = /303 { return 303 http://127.0.0.1:%%PORT_8082%%/echo; }
    }
}
EOF
$t->run_daemon(sub {
    my $sock = IO::Socket::INET->new(LocalAddr=>'127.0.0.1', LocalPort=>port(8082), Listen=>16, ReuseAddr=>1) or die $!;
    while (my $c = $sock->accept()) {
        my ($method) = scalar(<$c>) =~ /^(\S+)/;
        my %h;
        while (defined(my $l = <$c>)) {
            last if $l eq "\r\n";
            $h{lc $1} = $2 if $l =~ /^([^:]+):\s*(.*?)\r?\n$/;
        }
        my $len = $h{'content-length'} // 0;
        my $body = ''; read($c, $body, $len) if $len;
        my $report = join(':', $method, $body, $h{'content-type'} // '-', $h{'x-follow'} // '-');
        print $c "HTTP/1.1 200 OK\r\nX-Report: $report\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        close $c;
    }
});
$t->run();
for my $case (['302','POST','GET::-:1'], ['302','PUT','PUT:abc:text/plain:1'],
              ['303','PUT','GET::-:1'], ['307','POST','POST:abc:text/plain:1'],
              ['307','PUT','PUT:abc:text/plain:1']) {
    my ($code,$method,$expected) = @$case;
    like(http("$method /$code HTTP/1.0\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nabc"),
         qr/X-Report: \Q$expected\E/i, "$code $method follows with the correct method and body");
}
like(http("HEAD /303 HTTP/1.0\r\n\r\n"), qr/X-Report: HEAD::/i, '303 preserves HEAD');

for my $case (['/keep/302', 'POST', 'POST:abc:text/plain:1'],
              ['/keep/303', 'PUT', 'PUT:abc:text/plain:1'],
              ['/actual/303', 'POST', 'PUT:abc:text/plain:1'],
              ['/replace/307', 'PUT', 'PUT:payload-1:text/plain:1'],
              ['/replace/302', 'POST', 'GET::-:1'],
              ['/stream/302', 'POST', 'GET::-:1']) {
    my ($path, $method, $expected) = @$case;
    like(http("$method $path HTTP/1.0\r\nContent-Type: text/plain\r\n"
              . "Content-Length: 3\r\n\r\nabc"),
         qr/X-Report: \Q$expected\E\r/i, "$path: method and body on the wire");
}
like(http_get('/302?skip=00'), qr/^HTTP\/1\.[01] 302/, '00 bypasses');
like(http_get('/302?skip=0'), qr/X-Report: GET::/i, '0 follows');
like(http_get('/first'), qr/^HTTP\/1\.[01] 307/, 'bypass on second response');
like(http("POST /stream/307 HTTP/1.0\r\nContent-Length: 0\r\n\r\n"),
     qr/X-Report: POST::/i, 'bodyless request can keep its method');

# Exceed the client preread buffer, so nginx must stream the body.
my $body = 'a' x 65536;
for my $case (['302', 'POST', qr/X-Report: GET::-:1\r/i],
              ['303', 'PUT',  qr/X-Report: GET::-:1\r/i],
              ['307', 'PUT',  qr/^HTTP\/1\.1 307/]) {
    my ($code, $method, $expected) = @$case;
    like(http("$method /stream/$code HTTP/1.1\r\nHost: localhost\r\n"
              . "Connection: close\r\nContent-Length: 65536\r\n\r\n$body"),
         $expected, "$code $method with a streamed body");
}
