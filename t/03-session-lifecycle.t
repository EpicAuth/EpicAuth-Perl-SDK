use strict;
use warnings;
use 5.026000;

use Data::Dumper;
use JSON::PP ();
use Test::More;
use lib 'lib', 't/lib';

use EpicAuth::SDK;
use TestHelper qw(ed25519_test_keypair start_mock_server stop_mock_server);

my (undef, $pub_hex) = ed25519_test_keypair();
my $SECRET_SESSION_ID = 'sess_super_secret_token_987654';

my $server = start_mock_server(sub {
    my ($params, $raw_body, $count) = @_;
    my $type = $params->{type} // '';

    if ($type eq 'init') {
        return {
            body => {
                success   => JSON::PP::true,
                message   => 'Initialized',
                sessionid => $SECRET_SESSION_ID,
                appinfo   => {
                    numUsers          => '150',
                    numOnlineUsers    => 12,
                    numKeys           => '500',
                    version           => '1.0.0',
                    customerPanelLink => 'https://epicauth.cc/panel/demo',
                },
            },
        };
    }

    if ($type eq 'license') {
        if (($params->{sessionid} // '') ne $SECRET_SESSION_ID) {
            return { body => { success => JSON::PP::false, message => 'wrong sessionid' } };
        }
        return {
            body => {
                success => JSON::PP::true,
                message => 'Logged in',
                info    => {
                    username   => 'alice',
                    ip         => '127.0.0.1',
                    hwid       => $params->{hwid},
                    createdate => '1700000000',
                    lastlogin  => 1700001000,
                    subscriptions => [
                        {
                            subscription => 'pro',
                            key          => $params->{key},
                            expiry       => '1800000000',
                            timeleft     => '999999',
                            level        => '2',
                        },
                    ],
                },
            },
        };
    }

    if ($type eq 'check') {
        return {
            body => {
                success => ($params->{sessionid} // '') eq $SECRET_SESSION_ID ? JSON::PP::true : JSON::PP::false,
                message => 'Session valid',
            },
        };
    }

    if ($type eq 'logout') {
        return {
            body => {
                success => JSON::PP::true,
                message => 'Logged out',
            },
        };
    }

    return { body => { success => JSON::PP::false, message => "unexpected type: $type" } };
});

my $client = EpicAuth::SDK->new(
    name       => 'DemoApp',
    ownerid    => 'owner_abc',
    version    => '1.0.0',
    base_url   => $server->{url},
    public_key => $pub_hex,
);

# Session-bound method before init() must fail with NotInitialized
eval { $client->check() };
my $err = $@;
ok(eval { $err->isa('EpicAuth::SDK::Error::NotInitialized') }, 'check() before init() throws NotInitialized');

# 1. Init
ok($client->init(), 'init() succeeds');
ok($client->is_initialized, 'is_initialized is true after init()');

# Calling init() a second time must fail with AlreadyInitialized
eval { $client->init() };
$err = $@;
ok(eval { $err->isa('EpicAuth::SDK::Error::AlreadyInitialized') }, 'second init() throws AlreadyInitialized');

# Redaction checks: session_id must NOT appear in stringification or Data::Dumper
my $str = "$client";
unlike($str, qr/\Q$SECRET_SESSION_ID\E/, 'overloaded stringification redacts session_id');
like($str, qr/initialized=true/, 'stringification reports initialized=true');

my $dumped = Dumper($client);
unlike($dumped, qr/\Q$SECRET_SESSION_ID\E/, 'Data::Dumper does not expose private inside-out session_id');

# AppData snapshot & immutability
my $app = $client->app_data;
is($app->num_users,      150,                              'app_data num_users parsed from string');
is($app->online_users,   12,                               'app_data online_users parsed');
is($app->num_keys,       500,                              'app_data num_keys parsed');
is($app->app_ver,        '1.0.0',                          'app_data app_ver');
is($app->customer_panel, 'https://epicauth.cc/panel/demo', 'app_data customer_panel');

eval { $app->{num_users} = 999999 };
ok($@, 'mutating locked AppData snapshot dies');
is($client->app_data->num_users, 150, 'internal AppData remains unchanged');

# 2. License auth on the same session
my $user = $client->license(key => 'LIC-1234-ABCD', hwid => 'TEST-HWID-01');
ok($client->is_authenticated, 'is_authenticated is true after license()');
is($user->username,     'alice',        'user_data username');
is($user->hwid,         'TEST-HWID-01', 'user_data hwid');
is($user->subscription, 'pro',          'user_data primary subscription');
is($user->expires,      1800000000,     'user_data expires parsed as int');
is($user->createdate,   1700000000,     'user_data createdate parsed');
is($user->lastlogin,    1700001000,     'user_data lastlogin parsed');

# UserData snapshot immutability & array clone safety
eval { $user->{username} = 'mallory' };
ok($@, 'mutating locked UserData snapshot dies');
my $subs = $user->subscriptions;
push @$subs, 'injected';
is(scalar(@{ $client->user_data->subscriptions }), 1, 'mutating returned subscriptions array does not affect client state');

# 3. Check active session
ok($client->check(), 'check() succeeds with encapsulated session_id');

# 4. Logout clears state
ok($client->logout(), 'logout() succeeds');
ok(!$client->is_initialized,   'is_initialized is false after logout()');
ok(!$client->is_authenticated, 'is_authenticated is false after logout()');
is($client->user_data, undef,  'user_data is undef after logout()');

# Re-init after logout works
ok($client->init(), 're-init() after logout() succeeds');

stop_mock_server($server);
done_testing();
