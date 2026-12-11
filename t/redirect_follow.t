#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;
use Test::More;
use IO::Socket::INET;
use Test::Nginx;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/);
my $dir = $t->testdir();
$t->plan(29);
my $pd = port(8082);
my $dns = port(8984, udp => 1);

$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    resolver 127.0.0.1:%%PORT_8984_UDP%% ipv6=off;
    upstream route { server 127.0.0.1:8081; }
    upstream collision-group.test { server 127.0.0.1:8081; }
    server {
        listen 127.0.0.1:8080;
        proxy_redirect_follow on;

        proxy_set_header Host initial.test;
        proxy_set_header X-Private $proxy_redirect_follow_redirects;
        proxy_set_header Authorization "Basic fixture";
        proxy_set_header Cookie "session=fixture";
        proxy_http_version 1.1;
        location /test/ { proxy_pass http://route/dir/; }
        location = /variable-group {
            set $selected_route collision-group.test;
            proxy_pass http://$selected_route/dir/parent;
        }
        location = /named { error_page 418 = @route; return 418; }
        location @route { proxy_pass http://route; }
        location /collision/ { proxy_set_header Host collision.test:%%PORT_8082%%; proxy_pass http://route/dir/; }
        location /group/ { proxy_pass http://collision-group.test/dir/; }
        location /off/ { proxy_redirect_follow off; proxy_pass http://route/dir/; }
        location /signed/ { proxy_set_header Authorization "Digest fixture"; proxy_pass http://route/dir/; }
        location /custom/ { proxy_redirect_follow_statuses 404 502; proxy_redirect_follow_location $arg_target; proxy_redirect_follow_host $arg_host; proxy_pass http://route/dir/; }
        location /limit/ { proxy_redirect_follow_max_redirects $arg_limit; proxy_pass http://route/dir/; }
        location /slow/ { proxy_read_timeout 150ms; resolver_timeout 150ms; proxy_pass http://route/dir/; }
    }
    server {
        listen 127.0.0.1:8081;
        absolute_redirect off;
        location = /dir/rel { return 302 next?a=%2f&a=2#fragment; }
        location = /dir/parent { return 301 ../file; }
        location = /named { return 308 /file; }
        location = /dir/group { return 302 http://collision-group.test/file; }
        location = /dir/direct { return 307 http://collision.test:%%PORT_8082%%/step; }
        location = /dir/if-range { return 302 http://127.0.0.1:%%PORT_8082%%/if-range; }
        location = /dir/ip { return 302 http://127.0.0.1:%%PORT_8082%%/end; }
        location = /dir/connection { return 302 http://127.0.0.1:%%PORT_8082%%/conn; }
        location = /dir/dnswait { return 302 http://wait.test:%%PORT_8082%%/never; }
        location = /dir/timeout { return 302 http://127.0.0.1:%%PORT_8083%%/wait; }
        location = /dir/bad { return 302 //other.test/file; }
        location = /dir/query { return 302 ?foo=1; }
        location = /dir/fragment { return 302 "#anchor"; }
        location = /dir/scheme { return 302 file:///tmp/test; }
        location = /dir/missing { return 404; }
        location = /dir/see { return 303 /file; }
        location = /dir/unix { return 302 http://unix:/tmp/example:/foo; }
        location = /dir/dup { add_header Location /two; return 302 /one; }
        location = /dir/controls { add_header X-Accel-Limit-Rate 1; add_header X-Accel-Charset ignored; return 302 /file; }
        location = /dir/loop { return 302 /dir/loop; }
        location / { return 200 "A:$request_uri:$http_host:$http_x_private:$http_authorization:$request_method"; }
    }
    server {
        listen 127.0.0.1:8082;
        absolute_redirect off;
        location = /if-range { return 200 "range=$http_range;validator=$http_if_range"; }
        location = /conn { return 200 "peer=$connection;requests=$connection_requests"; }
        location = /step { return 302 end?q=1; }
        location / { return 200 "B:$request_uri:$http_host:$http_x_private:$http_authorization:$http_cookie:$http_range"; }
    }
}
EOF
# Quote '#' so it is part of the Location header rather than an nginx comment.
$t->run_daemon(sub {
    my $s = IO::Socket::INET->new(LocalAddr=>'127.0.0.1',LocalPort=>$dns,Proto=>'udp') or die $!;
    while (defined $s->recv(my $q,512)) {
        my $i=index($q,"\0",12); next if $i<12;
        next if index($q, 'wait') != -1;
        if (index($q, 'collision-group') != -1) {
            $s->send(substr($q,0,2).pack('nnnnn',0x8183,1,0,0,0).substr($q,12,$i-7));
            next;
        }
        my $answer=pack('nnnNnC4',0xc00c,1,1,10,4,127,0,0,1);
        $s->send(substr($q,0,2).pack('nnnnn',0x8180,1,1,0,0).substr($q,12,$i-7).$answer);
    }
});
$t->run_daemon(sub {
    my $s=IO::Socket::INET->new(LocalAddr=>'127.0.0.1',LocalPort=>port(8083),Listen=>8,ReuseAddr=>1) or die $!;
    while (my $c=$s->accept()) { select undef,undef,undef,0.6; close $c; }
});
$t->run();
like(http("GET /test/rel?old=1 HTTP/1.0\r\nHost: original.test\r\n\r\n"), qr!A:/dir/next\?a=%2f&a=2:initial.test:1:Basic fixture!, 'relative reference uses the outgoing URI and Host, not the client Host');
like(http_get('/test/parent'), qr!A:/file:!, 'relative dot segment');
like(http_get('/variable-group'), qr!A:/file:!,
     'relative redirect keeps the named upstream selected by a variable');
like(http_get('/named'), qr!A:/file:!, 'named location keeps route');
like(http_get('/test/direct'), qr!B:/end\?q=1:collision\.test:${pd}:2:::!, 'absolute goes via DNS, subsequent relative stays direct');
like(http("GET /test/ip HTTP/1.0\r\nRange: bytes=2-4\r\n\r\n"), qr!B:/end:127\.0\.0\.1:${pd}:1:::bytes=2-4!, 'direct literal preserves Range but not credentials');
like(http_get('/group/group'),qr!^HTTP/1\.[01] 502!, 'absolute with matching group uses DNS rather than group');
like(http_get('/collision/direct'),qr!B:/end\?q=1:collision\.test:${pd}!, 'absolute same authority skips the original group');
my ($id1, $count1) = http_get('/test/connection') =~ /peer=(\d+);requests=(\d+)/;
my ($id2, $count2) = http_get('/test/connection') =~ /peer=(\d+);requests=(\d+)/;
ok(defined $id1 && defined $id2 && $id1 ne $id2, 'native direct works on separate TCP connections');
is("$count1/$count2", '1/1', 'neither request required a reusable connection');
like(http("GET /test/if-range HTTP/1.0\r\nRange: bytes=1-2,5-6\r\nIf-Range: \"v1\"\r\n\r\n"),qr/range=bytes=1-2,5-6;validator="v1"/,'multi-range and If-Range travel together');
for my $s (qw/unix fragment scheme dup/) { like(http_get("/test/$s"),qr!^HTTP/1\.[01] 302!,"decline $s"); }
like(http_get('/test/see'), qr!A:/file:initial\.test:1:Basic fixture:GET$!,
     '303 follows by default and preserves GET');
like(http_get('/signed/rel'), qr/Digest fixture:GET/, 'relative redirect does not interpret authorization schemes');
like(http_get('/off/direct'),qr!^HTTP/1\.[01] 307!, 'off');
like(http_get('/custom/missing?target=/file&host=custom.test'),qr!A:/file:custom.test:1!, 'configured status, dynamic target and host');
like(http_get('/custom/see?target=/file&host=custom.test'),qr!^HTTP/1\.[01] 303!, 'nonmatching configured status');
like(http_get('/test/controls'),qr!A:/file:!, 'intermediate X-Accel controls do not govern final response');
like(http_get('/test/loop'),qr!^HTTP/1\.[01] 502!, 'loop stops at default maximum');
like(http_get('/limit/direct?limit=1'),qr!^HTTP/1\.[01] 502!, 'dynamic maximum');
like(http_get('/slow/timeout'),qr!^HTTP/1\.[01] 504!, 'uses proxy_read_timeout');
like(http_get('/slow/dnswait'),qr!^HTTP/1\.[01] 502!, 'uses resolver_timeout');
my $aborted = http("GET /slow/dnswait HTTP/1.0\r\n\r\n", start => 1);
select undef,undef,undef,0.05;
close $aborted;
select undef,undef,undef,0.2;
like(http_get('/test/ip'), qr!B:/end:!, 'client abort during DNS does not resume a dead request');
like(http_get('/test/parent'),qr!A:/file:!, 'worker remains usable');
like(http_get('/test/query'),qr!^HTTP/1\.[01] 502!, 'query reference follows and reaches hop limit');
like(http_get('/test/bad'),qr!^HTTP/1\.[01] 502!, 'network path uses same scheme and DNS');
