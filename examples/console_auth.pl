#!/usr/bin/env perl
use strict;
use warnings;
use 5.026000;

use EpicAuth::SDK;

sub prompt {
    my ($label) = @_;
    print "$label: ";
    my $line = <STDIN>;
    return '' unless defined $line;
    chomp $line;
    return $line;
}

my $client = EpicAuth::SDK->new(
    name    => $ENV{EPICAUTH_APP_NAME}    // '',
    ownerid => $ENV{EPICAUTH_OWNER_ID}    // '',
    version => $ENV{EPICAUTH_APP_VERSION} // '',
);

eval {
    $client->init();
    print "Initialized: $client\n";

    print "\nChoose an action:\n";
    print "  [1] License Key\n";
    print "  [2] Login\n";
    print "  [3] Register\n";
    print "  [4] Upgrade\n";
    my $choice = prompt("Selection");

    if ($choice eq '1') {
        my $key  = prompt("License key");
        my $code = prompt("2FA code (optional)");
        $client->license(key => $key, code => $code);
    }
    elsif ($choice eq '2') {
        my $u    = prompt("Username");
        my $p    = prompt("Password");
        my $code = prompt("2FA code (optional)");
        $client->login(username => $u, password => $p, code => $code);
    }
    elsif ($choice eq '3') {
        my $u = prompt("Username");
        my $p = prompt("Password");
        my $k = prompt("License key");
        $client->register(username => $u, password => $p, key => $k);
    }
    elsif ($choice eq '4') {
        my $u   = prompt("Username");
        my $k   = prompt("License key");
        my $msg = $client->upgrade(username => $u, key => $k);
        print "$msg\n";
    }
    else {
        die "Unknown selection '$choice'\n";
    }

    if (my $user = $client->user_data) {
        print "Welcome, ", $user->username, " (subscription: ", $user->subscription, ")\n";
    }

    $client->logout();
};
if (my $err = $@) {
    die "$err\n";
}
