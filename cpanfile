requires 'perl', '5.026000';

# Core Perl modules (explicitly declared with minimum versions)
requires 'Digest::SHA',     '0';
requires 'HTTP::Tiny',      '0.070';
requires 'JSON::PP',        '2.27300';
requires 'Math::BigInt',    '1.9998';
requires 'Scalar::Util',    '0';
requires 'Sys::Hostname',   '0';
requires 'Hash::Util',      '0';

# HTTPS transport support for HTTP::Tiny
requires 'IO::Socket::SSL', '2.000';

# Fast native Ed25519 verification (falls back to pure-Perl RFC 8032 if absent)
recommends 'CryptX',        '0.076';
recommends 'Mozilla::CA',   '0';

on 'configure' => sub {
    requires 'ExtUtils::MakeMaker', '6.64';
};

on 'test' => sub {
    requires 'Test::More',       '0.98';
    requires 'IO::Socket::INET', '0';
};
