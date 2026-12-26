#!/usr/bin/env perl
use strict;
use warnings;
use 5.026000;

use EpicAuth::SDK;

# Obtain credentials from https://epicauth.cc/app and export them:
#   export EPICAUTH_APP_NAME="YourApp"
#   export EPICAUTH_OWNER_ID="YourOwnerID"
#   export EPICAUTH_APP_VERSION="1.0.0"
#   export EPICAUTH_LICENSE="YOUR-LICENSE-KEY"

my $client = EpicAuth::SDK->new(
    name    => $ENV{EPICAUTH_APP_NAME}    // '',
    ownerid => $ENV{EPICAUTH_OWNER_ID}    // '',
    version => $ENV{EPICAUTH_APP_VERSION} // '',
);

my $key = $ENV{EPICAUTH_LICENSE} // '';
if (!length $key) {
    print "Enter license key: ";
    chomp($key = <STDIN> // '');
}

eval {
    $client->init();
    $client->license(key => $key);

    my $user = $client->user_data;
    print "Authenticated!\n";
    print "  Username:     ", $user->username,     "\n";
    print "  Subscription: ", $user->subscription, "\n";
    print "  HWID:         ", $user->hwid,         "\n";
    print "  Expires:      ", $user->expires,      "\n";

    $client->check();
    $client->logout();
};
if (my $err = $@) {
    if (eval { $err->isa('EpicAuth::SDK::Error::OutdatedVersion') }) {
        die "Outdated version! Download update: " . ($err->download_url // 'N/A') . "\n";
    }
    die "$err\n";
}
