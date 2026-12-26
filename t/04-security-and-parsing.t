use strict;
use warnings;
use 5.026000;

use JSON::PP ();
use Test::More;
use lib 'lib', 't/lib';

use EpicAuth::SDK;
use TestHelper qw(ed25519_test_keypair start_mock_server stop_mock_server);

my (undef, $pub_hex) = ed25519_test_keypair();
my $mode = 'missing_headers';

my $server = start_mock_server(sub {
    my ($params) = @_;
    my $type = $params->{type} // '';

    if ($type eq 'init') {
        my $ver = $params->{version} // '';
        if ($ver eq 'missing_headers') {
            return { sign => 0, body => { success => JSON::PP::true, sessionid => 's1' } };
        }
        if ($ver eq 'bad_sig') {
            return {
                sign => 1,
                sig  => ('00' x 64),
                body => { success => JSON::PP::true, sessionid => 's1' },
            };
        }
        if ($ver eq 'clock_desync') {
            return {
                sign => 1,
                ts   => time() - 120,
                body => { success => JSON::PP::true, sessionid => 's1' },
            };
        }
        if ($ver eq 'invalid_app') {
            return { sign => 0, body => 'EpicAuth_Invalid' };
        }
        if ($ver eq 'outdated') {
            return {
                sign => 1,
                body => {
                    success  => JSON::PP::false,
                    message  => 'invalidver',
                    download => 'https://epicauth.cc/dl/v2',
                },
            };
        }
        if ($ver eq 'resilient_json') {
            # Uses legacy typo "sucess", camelCase "sessionId" & "appInfo", and "N/A" numerics
            return {
                sign => 1,
                body => {
                    sucess    => JSON::PP::true,
                    sessionId => 'camel_sess_42',
                    appInfo   => {
                        numUsers          => 'N/A',
                        numOnlineUsers    => 'null',
                        numKeys           => '42.9',
                        version           => '1.0.0',
                        customerPanelLink => '',
                    },
                },
            };
        }
    }

    # Signature-exempt endpoints without signature headers
    if ($type eq 'log') {
        return { sign => 0, body => { success => JSON::PP::true, message => 'logged' } };
    }
    if ($type eq 'file') {
        return { sign => 0, body => { success => JSON::PP::true, contents => "BIN\x00DATA" } };
    }
    if ($type eq '2faenable') {
        return {
            sign => 0,
            body => {
                success   => JSON::PP::true,
                twoFactor => {
                    secret_code => 'JBSWY3DPEHPK3PXP',
                    QRCode      => 'otpauth://totp/EpicAuth:alice?secret=JBSWY3DPEHPK3PXP',
                },
            },
        };
    }
    if ($type eq '2fadisable') {
        return { sign => 0, body => { success => JSON::PP::true, message => '2FA disabled' } };
    }

    return { body => { success => JSON::PP::false, message => 'unknown' } };
});

sub make_client {
    my ($ver) = @_;
    return EpicAuth::SDK->new(
        name       => 'SecApp',
        ownerid    => 'owner1',
        version    => $ver,
        base_url   => $server->{url},
        public_key => $pub_hex,
    );
}

# 1. Missing signature headers
eval { make_client('missing_headers')->init() };
my $err = $@;
ok(eval { $err->isa('EpicAuth::SDK::Error::MissingSignatureHeaders') }, 'missing headers throws MissingSignatureHeaders');

# 2. Invalid Ed25519 signature
eval { make_client('bad_sig')->init() };
$err = $@;
ok(eval { $err->isa('EpicAuth::SDK::Error::SignatureVerification') }, 'bad signature throws SignatureVerification');

# 3. Clock desync (> 25s)
eval { make_client('clock_desync')->init() };
$err = $@;
ok(eval { $err->isa('EpicAuth::SDK::Error::ClockDesync') }, 'stale timestamp throws ClockDesync');
cmp_ok($err->clock_diff, '>=', 115, 'clock_diff reports drift seconds');

# 4. EpicAuth_Invalid plain text response
eval { make_client('invalid_app')->init() };
$err = $@;
ok(eval { $err->isa('EpicAuth::SDK::Error::InvalidApplication') }, 'EpicAuth_Invalid throws InvalidApplication');

# 5. Outdated version
eval { make_client('outdated')->init() };
$err = $@;
ok(eval { $err->isa('EpicAuth::SDK::Error::OutdatedVersion') }, 'invalidver throws OutdatedVersion');
is($err->download_url, 'https://epicauth.cc/dl/v2', 'OutdatedVersion captures download_url');

# 6. Resilient JSON parsing + signature-exempt endpoints
my $c = make_client('resilient_json');
ok($c->init(), 'init succeeds with sucess typo and camelCase sessionId/appInfo');
my $ad = $c->app_data;
is($ad->num_users,    0,  '"N/A" numUsers coerced to 0');
is($ad->online_users, 0,  '"null" numOnlineUsers coerced to 0');
is($ad->num_keys,     42, 'float string "42.9" numKeys coerced to 42');

ok($c->log('audit message'), 'signature-exempt log() succeeds without signature headers');
is($c->file('file_01'), "BIN\x00DATA", 'signature-exempt file() succeeds without signature headers');

my $tf = $c->enable_2fa();
is($tf->secret_code, 'JBSWY3DPEHPK3PXP', 'enable_2fa parses twoFactor camelCase secret_code');
like($tf->qr_code, qr/\Aotpauth:/, 'enable_2fa parses QRCode');
ok($c->disable_2fa('123456'), 'signature-exempt disable_2fa() succeeds');

stop_mock_server($server);
done_testing();
