use strict;
use warnings;
use 5.026000;

use Test::More;
use lib 'lib';

use EpicAuth::SDK;
use EpicAuth::SDK::Error;
use EpicAuth::SDK::HWID qw(get_hwid);

# Missing required constructor arguments
for my $case (
    [ 'missing name',    { ownerid => 'own', version => '1.0' } ],
    [ 'blank name',      { name => '   ', ownerid => 'own', version => '1.0' } ],
    [ 'missing ownerid', { name => 'app', version => '1.0' } ],
    [ 'missing version', { name => 'app', ownerid => 'own' } ],
    [ 'invalid base_url',{ name => 'app', ownerid => 'own', version => '1.0', base_url => 'not-a-url' } ],
    [ 'zero timeout',    { name => 'app', ownerid => 'own', version => '1.0', timeout => 0 } ],
    [ 'bad now_func',    { name => 'app', ownerid => 'own', version => '1.0', now_func => 'nope' } ],
) {
    my ($label, $args) = @$case;
    eval { EpicAuth::SDK->new(%$args) };
    my $err = $@;
    ok(
        eval { $err->isa('EpicAuth::SDK::Error::InvalidConfig') },
        "new() rejects $label with InvalidConfig"
    );
    is($err->code, 'invalid_config', "$label error code is invalid_config");
}

# Valid construction + defaults
my $client = EpicAuth::SDK->new(
    name    => 'MyApp',
    ownerid => 'owner123',
    version => '1.0.0',
);
is($client->name,     'MyApp',                         'name accessor');
is($client->ownerid,  'owner123',                      'ownerid accessor');
is($client->version,  '1.0.0',                         'version accessor');
is($client->base_url, 'https://epicauth.cc/api/1.3/',  'default base_url');
ok(!$client->is_initialized,   'initially not initialized');
ok(!$client->is_authenticated, 'initially not authenticated');
is($client->user_data, undef,  'user_data initially undef');
is($client->app_data,  undef,  'app_data initially undef');

# Structured error stringification
my $outdated = EpicAuth::SDK::Error::OutdatedVersion->new(
    download_url => 'https://example.com/update.zip',
);
like("$outdated", qr/download update at: https:\/\/example\.com\/update\.zip/, 'OutdatedVersion stringifies download_url');

my $desync = EpicAuth::SDK::Error::ClockDesync->new(clock_diff => 42);
like("$desync", qr/42s/, 'ClockDesync stringifies clock_diff');
is($desync->clock_diff, 42, 'ClockDesync clock_diff accessor');

# HWID
my $hwid = get_hwid();
ok(defined $hwid && length($hwid) > 0, 'get_hwid returns non-empty identifier');

done_testing();
