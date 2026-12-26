use strict;
use warnings;
use 5.026000;

use File::Temp qw(tempfile);
use JSON::PP ();
use Test::More;
use lib 'lib', 't/lib';

use EpicAuth::SDK;
use EpicAuth::SDK::Crypto qw(sha256_hex);
use TestHelper qw(ed25519_test_keypair start_mock_server stop_mock_server);

my (undef, $pub_hex) = ed25519_test_keypair();
my ($tfh, $token_file) = tempfile(UNLINK => 1);
print $tfh "my-secret-token\n";
close $tfh;

my $expected_thash = sha256_hex('my-secret-token');
my $blacklist_flag = 0;

my $server = start_mock_server(sub {
    my ($params, $raw_body, $count) = @_;
    my $type = $params->{type} // '';

    if ($type eq 'init') {
        my $ok = ($params->{hash} // '') eq 'deadbeef'
              && ($params->{token} // '') eq 'my-secret-token'
              && ($params->{thash} // '') eq $expected_thash;
        return {
            body => {
                success   => $ok ? JSON::PP::true : JSON::PP::false,
                sessionid => 'sess_api_01',
                message   => $ok ? 'ok' : 'bad hash/token',
            },
        };
    }

    if ($type eq 'login' || $type eq 'register') {
        return {
            body => {
                success => JSON::PP::true,
                info    => {
                    username   => $params->{username},
                    ip         => '10.0.0.1',
                    hwid       => $params->{hwid},
                    createdate => 1700000000,
                    lastlogin  => 1700000500,
                    subscriptions => [
                        { subscription => 'default', key => '', expiry => '1900000000', timeleft => 1000, level => '1' },
                    ],
                },
            },
        };
    }

    if ($type eq 'upgrade') {
        return { body => { success => JSON::PP::true, message => 'Upgraded!' } };
    }

    if ($type eq 'checkblacklist') {
        if ($params->{hwid} && $count > 10) {
            return { body => { success => JSON::PP::true, message => 'Client is blacklisted' } };
        }
        return { body => { success => JSON::PP::false, message => 'Client is not blacklisted' } };
    }

    if ($type eq 'var') {
        return { body => { success => JSON::PP::true, message => "val:$params->{varid}" } };
    }

    if ($type eq 'getvar') {
        return { body => { success => JSON::PP::true, response => "userval:$params->{var}" } };
    }

    if ($type eq 'setvar') {
        return { body => { success => JSON::PP::true, message => 'saved' } };
    }

    if ($type eq 'ban') {
        return { body => { success => JSON::PP::true, message => 'banned' } };
    }

    if ($type eq 'webhook') {
        return { body => { success => JSON::PP::true, response => "hook:$params->{webid}:$params->{params}" } };
    }

    if ($type eq 'fetchOnline') {
        return { body => { success => JSON::PP::true, users => [ { credential => 'a' }, { credential => 'b' } ] } };
    }

    if ($type eq 'fetchStats') {
        return {
            body => {
                success => JSON::PP::true,
                appinfo => {
                    numUsers          => 10,
                    numOnlineUsers    => 2,
                    numKeys           => 50,
                    version           => '1.0.0',
                    customerPanelLink => 'https://epicauth.cc/p',
                },
            },
        };
    }

    if ($type eq 'chatget') {
        return {
            body => {
                success  => JSON::PP::true,
                messages => [
                    { author => 'bob', message => 'hello', timestamp => '1700000100' },
                ],
            },
        };
    }

    if ($type eq 'chatsend') {
        return { body => { success => JSON::PP::true, message => 'sent' } };
    }

    if ($type eq 'changeUsername') {
        return { body => { success => JSON::PP::true, message => 'changed' } };
    }

    return { body => { success => JSON::PP::false, message => "unhandled $type" } };
});

my $client = EpicAuth::SDK->new(
    name          => 'ApiApp',
    ownerid       => 'owner_xyz',
    version       => '1.0.0',
    hash_to_check => 'deadbeef',
    token_path    => $token_file,
    base_url      => $server->{url},
    public_key    => $pub_hex,
);

ok($client->init(), 'init sends hash_to_check and token/thash');

my $u = $client->login(username => 'bob', password => 'secret', code => '654321');
is($u->username, 'bob', 'login populates user_data');

my $u2 = $client->register(username => 'charlie', password => 'pw', key => 'KEY-1');
is($u2->username, 'charlie', 'register populates user_data');

is($client->upgrade(username => 'charlie', key => 'KEY-2'), 'Upgraded!', 'upgrade returns server message');
is($client->check_blacklist(), 0, 'check_blacklist returns 0 when clean');
is($client->var('greeting'), 'val:greeting', 'var returns server variable');
is($client->get_var('theme'), 'userval:theme', 'get_var returns user variable');
ok($client->set_var('theme', 'dark'), 'set_var succeeds');
ok($client->ban(), 'ban succeeds');
is(
    $client->webhook(id => 'wh1', param => '?a=1', body => '{}', content_type => 'application/json'),
    'hook:wh1:?a=1',
    'webhook returns response'
);
is($client->fetch_online(), 2, 'fetch_online counts user array');

my $stats = $client->fetch_stats();
is($stats->num_users, 10, 'fetch_stats returns AppData');
is($client->app_data->num_keys, 50, 'fetch_stats caches AppData');

my $msgs = $client->chat_get('general');
is(scalar(@$msgs), 1, 'chat_get returns message list');
is($msgs->[0]->author, 'bob', 'chat_get message author');
is($msgs->[0]->timestamp, 1700000100, 'chat_get message timestamp');
ok($client->chat_send('general', 'hi'), 'chat_send returns true');

ok($client->change_username('charlie_new'), 'change_username succeeds');
is($client->user_data->username, 'charlie_new', 'change_username updates cached user_data');

# Trigger blacklisted response (count > 10)
eval { $client->check_blacklist() };
my $err = $@;
ok(eval { $err->isa('EpicAuth::SDK::Error::Blacklisted') }, 'blacklisted client throws EpicAuth::SDK::Error::Blacklisted');

stop_mock_server($server);
done_testing();
