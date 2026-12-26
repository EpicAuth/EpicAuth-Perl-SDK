package EpicAuth::SDK::Crypto;

use strict;
use warnings;
use 5.026000;

use Digest::SHA qw(sha256_hex sha512);
use Exporter 'import';
use Math::BigInt;

use EpicAuth::SDK::Error;

our $VERSION = '0.1.0';

use constant {
    ED25519_PUBLIC_KEY_SIZE => 32,
    ED25519_SIGNATURE_SIZE  => 64,
};

our @EXPORT_OK = qw(
    sha256_hex
    decode_hex
    ed25519_backend
    verify_signature
);

my $_BACKEND;

sub ed25519_backend {
    return $_BACKEND if defined $_BACKEND;
    if (eval { require Crypt::PK::Ed25519; 1 }) {
        $_BACKEND = 'Crypt::PK::Ed25519';
    }
    elsif (eval { require Crypt::NaCl::Sodium; 1 }) {
        $_BACKEND = 'Crypt::NaCl::Sodium';
    }
    else {
        $_BACKEND = 'PurePerl';
    }
    return $_BACKEND;
}

sub decode_hex {
    my ($hex_str, $label) = @_;
    $label //= 'hex';
    my $s = defined $hex_str ? "$hex_str" : '';
    $s =~ s/^\s+//;
    $s =~ s/\s+$//;

    if (!length($s) || (length($s) % 2) != 0 || $s !~ /\A[0-9a-fA-F]+\z/) {
        EpicAuth::SDK::Error::SignatureVerification->throw(
            message => "failed to decode $label hex",
        );
    }
    return pack('H*', $s);
}

sub verify_signature {
    my (%args) = @_;
    my $pub_hex = $args{public_key_hex};
    my $sig_hex = $args{signature_hex};
    my $message = defined $args{message} ? $args{message} : '';

    my $pub_bytes = decode_hex($pub_hex, 'public key');
    if (length($pub_bytes) != ED25519_PUBLIC_KEY_SIZE) {
        EpicAuth::SDK::Error::SignatureVerification->throw(
            message => sprintf(
                'invalid public key length: got %d, want %d',
                length($pub_bytes), ED25519_PUBLIC_KEY_SIZE
            ),
        );
    }

    my $sig_bytes = decode_hex($sig_hex, 'signature');
    if (length($sig_bytes) != ED25519_SIGNATURE_SIZE) {
        EpicAuth::SDK::Error::SignatureVerification->throw(
            message => sprintf(
                'invalid signature length: got %d, want %d',
                length($sig_bytes), ED25519_SIGNATURE_SIZE
            ),
        );
    }

    my $backend = $args{backend} // ed25519_backend();

    if ($backend eq 'Crypt::PK::Ed25519') {
        my $ok = eval {
            my $pk = Crypt::PK::Ed25519->new();
            $pk->import_key_raw($pub_bytes, 'public');
            $pk->verify_message($sig_bytes, $message) ? 1 : 0;
        };
        return $ok ? 1 : 0;
    }

    if ($backend eq 'Crypt::NaCl::Sodium') {
        my $ok = eval {
            my $sign = Crypt::NaCl::Sodium->sign();
            $sign->verify($sig_bytes, $message, $pub_bytes) ? 1 : 0;
        };
        return $ok ? 1 : 0;
    }

    return _pure_perl_ed25519_verify($pub_bytes, $sig_bytes, $message);
}

# ---------------------------------------------------------------------------
# Pure-Perl RFC 8032 Ed25519 Verification Fallback (core Math::BigInt + SHA-512)
# Used automatically when CryptX (Crypt::PK::Ed25519) / Crypt::NaCl::Sodium
# are not installed.
# ---------------------------------------------------------------------------

my ($_P, $_L, $_D, $_SQRT_M1, $_B_POINT, $_ZERO, $_ONE, $_TWO);

sub _init_ed25519_constants {
    return if defined $_P;

    $_ZERO = Math::BigInt->new(0);
    $_ONE  = Math::BigInt->new(1);
    $_TWO  = Math::BigInt->new(2);

    # p = 2^255 - 19
    $_P = Math::BigInt->new(2)->bpow(255)->bsub(19);

    # L = 2^252 + 27742317777372353535851937790883648493
    $_L = Math::BigInt->new(2)->bpow(252)->badd(
        Math::BigInt->new('27742317777372353535851937790883648493')
    );

    # d = -121665 * inv(121666) mod p
    my $inv121666 = Math::BigInt->new(121666)->bmodinv($_P);
    $_D = Math::BigInt->new(-121665)->bmul($inv121666)->bmod($_P);

    # sqrt(-1) = 2^((p - 1) / 4) mod p
    my $exp = $_P->copy()->bsub(1)->bdiv(4);
    $_SQRT_M1 = Math::BigInt->new(2)->bmodpow($exp, $_P);

    # Base point B: By = 4 * inv(5) mod p, Bx > 0 even
    my $by = Math::BigInt->new(4)->bmul(Math::BigInt->new(5)->bmodinv($_P))->bmod($_P);
    my $bx = _recover_x($by, 0);
    my $bt = $bx->copy()->bmul($by)->bmod($_P);
    $_B_POINT = [ $bx, $by, $_ONE->copy(), $bt ];
}

sub _le_bytes_to_bigint {
    my ($bytes) = @_;
    my $rev_hex = unpack('H*', scalar reverse $bytes);
    return Math::BigInt->from_hex('0x' . $rev_hex);
}

sub _recover_x {
    my ($y, $sign) = @_;
    return undef if $y->bcmp($_P) >= 0;

    # x^2 = (y^2 - 1) / (d*y^2 + 1) mod p
    my $y2  = $y->copy()->bmul($y)->bmod($_P);
    my $num = $y2->copy()->bsub(1)->bmod($_P);
    my $den = $_D->copy()->bmul($y2)->badd(1)->bmod($_P);
    my $x2  = $num->bmul($den->bmodinv($_P))->bmod($_P);

    if ($x2->is_zero()) {
        return $sign ? undef : $_ZERO->copy();
    }

    # x = x2^((p + 3) / 8) mod p
    my $exp = $_P->copy()->badd(3)->bdiv(8);
    my $x   = $x2->copy()->bmodpow($exp, $_P);

    my $check = $x->copy()->bmul($x)->bsub($x2)->bmod($_P);
    if (!$check->is_zero()) {
        $x->bmul($_SQRT_M1)->bmod($_P);
        $check = $x->copy()->bmul($x)->bsub($x2)->bmod($_P);
        return undef unless $check->is_zero();
    }

    my $is_odd = $x->is_odd() ? 1 : 0;
    if ($is_odd != $sign) {
        $x = $_P->copy()->bsub($x)->bmod($_P);
    }
    return $x;
}

sub _point_decompress {
    my ($bytes) = @_;
    return undef unless defined $bytes && length($bytes) == 32;

    my $last_byte = ord(substr($bytes, 31, 1));
    my $sign = ($last_byte & 0x80) ? 1 : 0;

    my $copy = $bytes;
    substr($copy, 31, 1, chr($last_byte & 0x7F));

    my $y = _le_bytes_to_bigint($copy);
    return undef if $y->bcmp($_P) >= 0;

    my $x = _recover_x($y, $sign);
    return undef unless defined $x;

    my $t = $x->copy()->bmul($y)->bmod($_P);
    return [ $x, $y, $_ONE->copy(), $t ];
}

sub _point_add {
    my ($P, $Q) = @_;
    my ($X1, $Y1, $Z1, $T1) = @$P;
    my ($X2, $Y2, $Z2, $T2) = @$Q;

    my $A = $Y1->copy()->bsub($X1)->bmul($Y2->copy()->bsub($X2))->bmod($_P);
    my $B = $Y1->copy()->badd($X1)->bmul($Y2->copy()->badd($X2))->bmod($_P);
    my $C = $_TWO->copy()->bmul($_D)->bmul($T1)->bmul($T2)->bmod($_P);
    my $D = $_TWO->copy()->bmul($Z1)->bmul($Z2)->bmod($_P);

    my $E = $B->copy()->bsub($A)->bmod($_P);
    my $F = $D->copy()->bsub($C)->bmod($_P);
    my $G = $D->copy()->badd($C)->bmod($_P);
    my $H = $B->copy()->badd($A)->bmod($_P);

    my $X3 = $E->copy()->bmul($F)->bmod($_P);
    my $Y3 = $G->copy()->bmul($H)->bmod($_P);
    my $T3 = $E->copy()->bmul($H)->bmod($_P);
    my $Z3 = $F->copy()->bmul($G)->bmod($_P);

    return [ $X3, $Y3, $Z3, $T3 ];
}

sub _point_mul {
    my ($s, $P) = @_;
    my $Q = [ $_ZERO->copy(), $_ONE->copy(), $_ONE->copy(), $_ZERO->copy() ];
    my $R = [ map { $_->copy() } @$P ];
    my $k = $s->copy();

    while (!$k->is_zero()) {
        if ($k->is_odd()) {
            $Q = _point_add($Q, $R);
        }
        $R = _point_add($R, $R);
        $k->brsft(1);
    }
    return $Q;
}

sub _point_equal {
    my ($P, $Q) = @_;
    my ($X1, $Y1, $Z1) = @$P;
    my ($X2, $Y2, $Z2) = @$Q;

    my $dx = $X1->copy()->bmul($Z2)->bsub($X2->copy()->bmul($Z1))->bmod($_P);
    return 0 unless $dx->is_zero();

    my $dy = $Y1->copy()->bmul($Z2)->bsub($Y2->copy()->bmul($Z1))->bmod($_P);
    return $dy->is_zero() ? 1 : 0;
}

sub _pure_perl_ed25519_verify {
    my ($pub_bytes, $sig_bytes, $message) = @_;
    _init_ed25519_constants();

    my $A = _point_decompress($pub_bytes);
    return 0 unless defined $A;

    my $R_bytes = substr($sig_bytes, 0, 32);
    my $S_bytes = substr($sig_bytes, 32, 32);

    my $R = _point_decompress($R_bytes);
    return 0 unless defined $R;

    my $S = _le_bytes_to_bigint($S_bytes);
    return 0 if $S->bcmp($_L) >= 0;

    my $h_digest = sha512($R_bytes . $pub_bytes . $message);
    my $h = _le_bytes_to_bigint($h_digest)->bmod($_L);

    my $lhs = _point_mul($S, $_B_POINT);
    my $rhs = _point_add($R, _point_mul($h, $A));

    return _point_equal($lhs, $rhs);
}

1;

__END__

=head1 NAME

EpicAuth::SDK::Crypto - Ed25519 signature verification and SHA-256 helpers

=head1 DESCRIPTION

Verifies EpicAuth Ed25519 response signatures. Automatically prefers native C
acceleration via L<Crypt::PK::Ed25519> (from C<CryptX>) or
L<Crypt::NaCl::Sodium> when installed, and transparently falls back to an
RFC 8032 pure-Perl verifier powered by core L<Math::BigInt> and L<Digest::SHA>.

=cut
