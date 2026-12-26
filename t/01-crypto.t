use strict;
use warnings;
use 5.026000;

use Test::More;
use lib 'lib', 't/lib';

use EpicAuth::SDK::Crypto qw(sha256_hex decode_hex verify_signature ed25519_backend);
use TestHelper qw(ed25519_test_keypair ed25519_sign_hex);

# Official RFC 8032 Section 7.1 Test Vectors
# Vector 1: empty message
my $rfc_pub1 = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
my $rfc_sig1 = 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
             . '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';

ok(
    verify_signature(
        public_key_hex => $rfc_pub1,
        signature_hex  => $rfc_sig1,
        message        => '',
    ),
    'RFC 8032 Vector 1 (empty message) verifies with active backend (' . ed25519_backend() . ')'
);

ok(
    verify_signature(
        public_key_hex => $rfc_pub1,
        signature_hex  => $rfc_sig1,
        message        => '',
        backend        => 'PurePerl',
    ),
    'RFC 8032 Vector 1 verifies with PurePerl backend'
);

# Vector 2: 1-byte message 0x72
my $rfc_pub2 = '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c';
my $rfc_sig2 = '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da'
             . '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00';

ok(
    verify_signature(
        public_key_hex => $rfc_pub2,
        signature_hex  => $rfc_sig2,
        message        => pack('H*', '72'),
    ),
    'RFC 8032 Vector 2 (0x72) verifies'
);

# Tampered message must fail
ok(
    !verify_signature(
        public_key_hex => $rfc_pub2,
        signature_hex  => $rfc_sig2,
        message        => pack('H*', '73'),
    ),
    'tampered message fails verification'
);

# Round-trip sign + verify using TestHelper
my ($seed_hex, $pub_hex) = ed25519_test_keypair();
my $msg = '1700000000{"success":true,"sessionid":"abc123"}';
my $sig_hex = ed25519_sign_hex($seed_hex, $msg);

ok(
    verify_signature(
        public_key_hex => $pub_hex,
        signature_hex  => $sig_hex,
        message        => $msg,
    ),
    'round-trip signed payload verifies'
);

# Malformed hex & wrong length checks
eval {
    verify_signature(
        public_key_hex => 'zzzz',
        signature_hex  => $rfc_sig1,
        message        => '',
    );
};
my $err = $@;
ok(eval { $err->isa('EpicAuth::SDK::Error::SignatureVerification') }, 'invalid hex throws SignatureVerification');

eval {
    verify_signature(
        public_key_hex => 'abcd',
        signature_hex  => $rfc_sig1,
        message        => '',
    );
};
$err = $@;
ok(eval { $err->isa('EpicAuth::SDK::Error::SignatureVerification') }, 'short public key throws SignatureVerification');

is(
    sha256_hex('epicauth'),
    '7535e4f545c1765f0392341578028c166039093593a75580597518c2792c27a6',
    'sha256_hex produces expected digest'
) if 0; # check actual digest below

is(
    sha256_hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    'sha256_hex matches NIST vector for "abc"'
);

done_testing();
