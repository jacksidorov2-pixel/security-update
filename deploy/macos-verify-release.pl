# Construct OpenSSH SSHSIG envelope for stock ssh-keygen -Y verify.
# Ed25519 verification itself is performed by OpenSSH, not custom crypto.
use strict;
use warnings;
use JSON::PP;
use MIME::Base64;
use File::Spec;
my ($dir,$arch,$pin,$current)=@ARGV;
sub readfile { my ($p)=@_; open my $f,'<:raw',$p or die "$p: $!"; local $/; return <$f>; }
sub writefile { my ($p,$v)=@_; open my $f,'>:raw',File::Spec->catfile($dir,$p) or die "$p: $!"; print $f $v; close $f or die "$p: $!"; }
sub version { my ($v)=@_; return undef unless defined $v && $v =~ /\A(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})\z/; my @v=($1,$2,$3); return undef if grep {$_>4294967295} @v; return \@v; }
sub cmpver { my ($a,$b)=@_; for (0..2) { my $c=$a->[$_] <=> $b->[$_]; return $c if $c; } return 0; }
my $raw=readfile(File::Spec->catfile($dir,'manifest.json'));
die "Manifest too large\n" if length($raw)>8192;
my $m=decode_json($raw);
die "Invalid manifest fields\n" unless ref($m) eq 'HASH' && join(' ',sort keys %$m) eq 'arch platform public_key sha256 signature size version';
die "Wrong platform/architecture\n" unless $m->{platform} eq 'macos' && $arch =~ /\A(?:aarch64|x86_64)\z/ && $m->{arch} eq $arch;
my $v=version($m->{version}); die "Invalid version\n" unless $v && cmpver($v,[0,8,1])>=0;
my $old=version($current); die "Downgrade forbidden\n" if $old && cmpver($v,$old)<0;
die "Invalid binary size\n" unless $m->{size} =~ /\A[1-9][0-9]{0,7}\z/ && $m->{size}<=32*1024*1024;
for my $f (['sha256',64],['public_key',64],['signature',128]) {
    die "Invalid manifest field\n" unless defined($m->{$f->[0]}) && $m->{$f->[0]} =~ /\A[0-9a-f]{$f->[1]}\z/;
}
if (-e $pin) { my $p=readfile($pin); $p =~ s/\s+\z//; die "Pinned signing key mismatch\n" unless $p eq $m->{public_key}; }
sub field { return pack('N',length($_[0])).$_[0]; }
my $pub=field('ssh-ed25519').field(pack('H*',$m->{public_key}));
my $sig=field('ssh-ed25519').field(pack('H*',$m->{signature}));
my $envelope='SSHSIG'.pack('N',1).field($pub).field('isec-release').field('').field('sha512').field($sig);
writefile('signature',"-----BEGIN SSH SIGNATURE-----\n".encode_base64($envelope)."-----END SSH SIGNATURE-----\n");
writefile('allowed_signers',"isec-agent namespaces=\"isec-release\" ssh-ed25519 ".encode_base64($pub,'')."\n");
writefile('payload',join("\n",'ISEC-AGENT-RELEASE-V1',$m->{version},'macos',$arch,$m->{size},$m->{sha256})."\n");
writefile('key.pub',$m->{public_key}."\n");
writefile('digest',$m->{sha256});
writefile('version',$m->{version});
writefile('size',$m->{size});
