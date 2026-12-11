#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;
use Test::More;
use Test::Nginx;

plan skip_all => 'requires expr and proxy headers control'
    unless $ENV{TEST_NGINX_FOLLOW_HEADERS_CONTROL};

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(4);
$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    log_format wire '$server_port $uri $http_x_follow $http_x_selector '
                    '$http_x_probe $http_x_first_only $http_x_confirm $http_x_location '
                    '$http_x_host $http_x_sni';
    map $proxy_redirect_follow_redirects $upstream_selector {
        volatile;
        0 origin;
        default redirect;
    }
    expr followed num_gt $proxy_redirect_follow_redirects 0;
    expr selected str_eq $upstream_selector redirect;

    server {
        listen 127.0.0.1:8080;
        proxy_redirect_follow on;
        proxy_request_header_control set X-Follow $proxy_redirect_follow_redirects;
        proxy_request_header_control set X-Selector $upstream_selector;
        proxy_request_header_control set X-Location $proxy_redirect_follow_location;
        proxy_request_header_control set X-Host $proxy_redirect_follow_host;
        proxy_request_header_control set X-SNI $proxy_redirect_follow_ssl_server_name;
        when followed {
            proxy_request_header_control set X-Probe followed;
            proxy_request_header_control clear X-First-Only;
        }
        when selected {
            proxy_request_header_control set X-Confirm yes;
        }
        location / { proxy_pass http://127.0.0.1:8081; }
        location = /disabled {
            proxy_redirect_follow off;
            proxy_pass http://127.0.0.1:8081;
        }
    }
    server {
        listen 127.0.0.1:8081;
        access_log %%TESTDIR%%/wire.log wire;
        absolute_redirect off;
        location = /start { return 302 /relative; }
        location = /relative { return 307 http://127.0.0.1:%%PORT_8082%%/absolute; }
        location = /disabled { return 302 /unexpected; }
        location / { return 200 ordinary; }
    }
    server {
        listen 127.0.0.1:8082;
        access_log %%TESTDIR%%/wire.log wire;
        return 200 final;
    }
}
EOF
$t->run();

sub request {
    my ($path) = @_;
    return http("GET $path HTTP/1.0\r\nHost: test.example\r\n"
                . "X-Probe: client\r\nX-First-Only: present\r\n\r\n");
}

like(request('/start'), qr/^HTTP\/1\.[01] 200 .*final$/s, 'follows both hops');
like(request('/plain'), qr/^HTTP\/1\.[01] 200 .*ordinary$/s, 'ordinary request');
like(request('/disabled'), qr/^HTTP\/1\.[01] 302 /, 'disabled redirect');
$t->stop();

my ($a, $b) = (port(8081), port(8082));
is_deeply([split /\n/, $t->read_file('wire.log')], [
    "$a /start 0 origin client present - - - -",
    "$a /relative 1 redirect followed - yes /relative 127.0.0.1:$a -",
    "$b /absolute 2 redirect followed - yes http://127.0.0.1:$b/absolute 127.0.0.1:$b -",
    "$a /plain 0 origin client present - - - -",
    "$a /disabled 0 origin client present - - - -",
], 'each upstream receives the headers selected for its own hop');
