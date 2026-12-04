#!/usr/bin/perl
# Render the fixed LaunchAgent template without array-index mutations.
# Paths are XML text, not shell code. The resulting argv must have four elements.
use strict;
use warnings;
die "Usage: macos-render-launchagent.pl TEMPLATE ABSOLUTE_HOME\n" unless @ARGV == 2;
my ($template, $home) = @ARGV;
die "Invalid employee home directory\n" unless $home =~ m{\A/[^\x00-\x1f]+\z} && $home ne '/';
open my $f, '<:raw', $template or die "Cannot open LaunchAgent template: $!\n";
local $/;
my $xml = <$f>;
close $f or die "Cannot close template: $!\n";
$home =~ s/&/&amp;/g;
$home =~ s/</&lt;/g;
$home =~ s/>/&gt;/g;
$home =~ s/"/&quot;/g;
$home =~ s/'/&apos;/g;
my $replacements = ($xml =~ s{/Users/REPLACE_ME}{$home}g);
die "Invalid LaunchAgent template\n" unless $replacements == 3;
binmode STDOUT, ':raw';
print $xml or die "Cannot write LaunchAgent: $!\n";
