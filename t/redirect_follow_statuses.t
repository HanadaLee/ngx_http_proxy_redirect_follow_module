#!/usr/bin/perl

# (C) Hanada

use warnings;
use strict;
use Test::More;
use Test::Nginx;

my $t = Test::Nginx->new()->has(qw/http proxy/)->plan(6);
for my $case (['300 404 599', 1], ['$arg_code', 0], ['301 $arg_code', 0],
              ['299', 0], ['600', 0], ['3xx', 0]) {
    my ($codes, $valid) = @$case;
    $t->write_file_expand('nginx.conf', <<"EOF");
%%TEST_GLOBALS%%
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    proxy_redirect_follow_statuses $codes;
    server { listen 127.0.0.1:8080; }
}
EOF
    my $out = $t->dump_config();
    if ($valid) {
        is($?, 0, "accept literal statuses $codes") or diag $out;
    } else {
        ok($? && $out =~ /invalid status code/, "reject $codes during configuration") or diag $out;
    }
}
