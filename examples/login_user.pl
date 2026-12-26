#!/usr/bin/env perl
use strict;
use warnings;
use 5.026000;

use EpicAuth::SDK;

my $client = EpicAuth::SDK->new(
    name    => $ENV{EPICAUTH_APP_NAME}    // '',
    ownerid => $ENV{EPICAUTH_OWNER_ID}    // '',
    version => $ENV{EPICAUTH_APP_VERSION} // '',
);

my $username = $ENV{EPICAUTH_USERNAME} // '';
my $password = $ENV{EPICAUTH_PASSWORD} // '';
my $code     = $ENV{EPICAUTH_2FA_CODE} // '';

if (!length $username) {
    print "Username: ";
    chomp($username = <STDIN> // '');
}
if (!length $password) {
    print "Password: ";
    chomp($password = <STDIN> // '');
}

eval {
    $client->init();
    $client->login(
        username => $username,
        password => $password,
        code     => $code,
    );

    my $user = $client->user_data;
    print "Logged in as ", $user->username, " (", $user->subscription, ")\n";

    my $stats = $client->fetch_stats();
    print sprintf(
        "App stats: %d users, %d online, %d keys (v%s)\n",
        $stats->num_users, $stats->online_users, $stats->num_keys, $stats->app_ver
    );

    $client->logout();
};
if (my $err = $@) {
    die "$err\n";
}
