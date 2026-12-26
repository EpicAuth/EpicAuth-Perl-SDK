use strict;
use warnings;
use 5.026000;

use ExtUtils::MakeMaker 6.64;

WriteMakefile(
    NAME             => 'EpicAuth::SDK',
    AUTHOR           => 'EpicAuth <support@epicauth.cc>',
    VERSION_FROM     => 'lib/EpicAuth/SDK.pm',
    ABSTRACT_FROM    => 'lib/EpicAuth/SDK.pm',
    LICENSE          => 'open_source',
    MIN_PERL_VERSION => '5.026000',

    CONFIGURE_REQUIRES => {
        'ExtUtils::MakeMaker' => '6.64',
    },

    PREREQ_PM => {
        'Digest::SHA'     => '0',
        'Hash::Util'      => '0',
        'HTTP::Tiny'      => '0.070',
        'IO::Socket::SSL' => '2.000',
        'JSON::PP'        => '2.27300',
        'Math::BigInt'    => '1.9998',
        'Scalar::Util'    => '0',
        'Sys::Hostname'   => '0',
    },

    TEST_REQUIRES => {
        'IO::Socket::INET' => '0',
        'Test::More'       => '0.98',
    },

    META_MERGE => {
        'meta-spec' => { version => 2 },
        resources   => {
            homepage   => 'https://epicauth.cc',
            repository => {
                type => 'git',
                url  => 'https://github.com/EpicAuth/EpicAuth-Perl-SDK.git',
                web  => 'https://github.com/EpicAuth/EpicAuth-Perl-SDK',
            },
            bugtracker => {
                web => 'https://github.com/EpicAuth/EpicAuth-Perl-SDK/issues',
            },
        },
        prereqs => {
            runtime => {
                recommends => {
                    'CryptX'      => '0.076',
                    'Mozilla::CA' => '0',
                },
            },
        },
    },

    dist  => { COMPRESS => 'gzip -9f', SUFFIX => 'gz' },
    clean => { FILES    => 'EpicAuth-SDK-*' },
);
