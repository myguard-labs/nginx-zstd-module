use Test::Nginx::Socket;
use Digest::SHA qw(sha256 sha256_hex);
use MIME::Base64 qw(encode_base64);
use File::Temp qw(tempdir);
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';
use CompressionRoundtrip qw(assert_decoders);

# the .br sidecar fixture below is built with the brotli CLI
assert_decoders('brotli');

# Dictionary negotiation and wire format. Everything derives from the
# dictionary constant below: its hash, the Available-Dictionary value,
# and the prologue regexes — nothing on the wire is hardcoded.
#
# The Content-Encoding assertion on EVERY block is load-bearing, not
# decoration: this suite's negative paths degrade gracefully to the
# base coding, and WRINKLES 16's base64 bug (every valid header
# rejected, all elections silently degraded) was invisible until the
# expected CE was pinned per case. Byte-exact decode roundtrips and
# the checksum-flag witness live in the shell tool, which drives the
# reference CLIs.

our $dict    = "const shared = 'negotiation fixture material';\n" x 40;

# a body + its .br sidecar for the static-vs-dictionary interplay
# blocks (the brotli CLI is already a suite dependency elsewhere)
our $src_js = "sidecar interplay body: " . ("shared material line\n" x 30);
our $br_sidecar;
{
    my $tdir = tempdir(CLEANUP => 1);
    open my $fh, '>', "$tdir/f" or die $!;
    binmode $fh; print $fh $src_js; close $fh;
    system("brotli -f -o $tdir/f.br $tdir/f") == 0 or die "brotli fixture";
    open my $bh, '<', "$tdir/f.br" or die $!;
    binmode $bh; local $/; $br_sidecar = <$bh>; close $bh;
}

# a .zst sidecar the frame probe accepts, built by hand so the suite needs
# no zstd CLI: magic, a frame header with a 1 KB window, one raw last
# block holding "hi\n" (the shape the reduced-backend CI job serves)
our $zst_sidecar = "\x28\xB5\x2F\xFD\x00\x00\x19\x00\x00hi\n";

our $hex     = sha256_hex($dict);
our $raw     = sha256($dict);
our $b64     = encode_base64($raw, "");
our $bad_b64 = encode_base64("\x00" x 32, "");

# for the trust_hashes-verbatim proof: a well-formed literal that is
# deliberately NOT the fixture's hash, in every encoding the proof
# needs (config hex, client base64, prologue raw)
our $odd_raw = "\x01" x 32;
our $odd_hex = "01" x 32;
our $odd_b64 = encode_base64($odd_raw, "");

# twenty dictionaries (parent #322): above sixteen the store's lookup is a
# binary search over the digest-sorted pointer array instead of a linear
# scan; these fixtures make a location carry enough entries to take that
# branch, and the negotiated one sits mid-list in declaration order.
our @many     = map { "filler dictionary number $_ content
" x 20 } 1..19;
our $mid_raw  = sha256($many[12]);
our $mid_b64  = encode_base64($mid_raw, "");
our $many_cfg = join("
", "    compression_dict_file html/app.dict;",
                     map { "    compression_dict_file html/many_$_.dict;" } 1..19);
our @many_files = ([ "app.dict" => $dict ], map { [ "many_$_.dict" => $many[$_ - 1] ] } 1..19);

# the threshold itself: sixteen entries stay on the linear scan, seventeen
# take the binary search (nelts > 16). The two paths are indistinguishable
# from the wire, so these pin that neither side of the boundary loses an
# entry: the last-declared dictionary at sixteen, and at seventeen the
# highest-sorting digest, the search's upper edge.
our @many16_files = ([ "app.dict" => $dict ], map { [ "many_$_.dict" => $many[$_ - 1] ] } 1..15);
our $many16_cfg   = join("
", "    compression_dict_file html/app.dict;",
                         map { "    compression_dict_file html/many_$_.dict;" } 1..15);
our $last16_raw   = sha256($many[14]);
our $last16_b64   = encode_base64($last16_raw, "");
our @many17_files = ([ "app.dict" => $dict ], map { [ "many_$_.dict" => $many[$_ - 1] ] } 1..16);
our $many17_cfg   = join("
", "    compression_dict_file html/app.dict;",
                         map { "    compression_dict_file html/many_$_.dict;" } 1..16);
our $hi17_raw     = (sort { $a cmp $b } ($raw, map { sha256($many[$_ - 1]) } 1..16))[-1];
our $hi17_b64     = encode_base64($hi17_raw, "");

# dcz: 40-byte skippable frame (magic 0x184D2A5E LE, size 0x20 LE,
# SHA-256), then the zstd magic of the checksummed stream
our $dcz_re = qr/^\x5E\x2A\x4D\x18\x20\x00\x00\x00\Q$raw\E\x28\xB5\x2F\xFD/s;

# dcb: 36 raw bytes (0xFF "DCB", SHA-256) the decoder never sees
our $dcb_re = qr/^\xFF\x44\x43\x42\Q$raw\E/s;

# RFC 9842 §8 secure-context gate (#158): a dictionary coding is only
# elected on a secure context, and Test::Nginx::Socket has no TLS client
# — every connection here is cleartext. So the negotiation blocks below,
# which model a normal HTTPS deployment, run behind an http-level
# compression_dict_assume_secure_transport (the TLS-terminating-proxy
# acknowledgement) injected here. Blocks carrying a "--- secure_context"
# section opt OUT of the injection: they exercise the real
# fail-closed default over a genuine cleartext connection.
add_block_preprocessor(sub {
    my $block = shift;

    # The opt-out is the block's own "--- secure_context" section, not
    # its title: a renamed title must not silently move a block behind
    # the injected acknowledgement, where dcz elects either way and the
    # fail-closed proof is lost without any assertion going red. The
    # title is still checked, in the other direction only: a block that
    # names the gate and forgot the section is a mistake, said loudly.
    if (defined $block->secure_context) {
        return;
    }

    die $block->name . ": names secure-context but has no "
        . "\"--- secure_context\" section\n"
        if defined($block->name) && $block->name =~ /secure-context/;

    my $hc = $block->http_config;
    $hc = defined($hc) ? $hc : '';
    $block->set_value('http_config',
                      "compression_dict_assume_secure_transport on;\n$hc");
});

no_long_string();
log_level 'warn';
repeat_each(1);
plan 'no_plan';
run_tests();

__DATA__


=== TEST 1: dcz elects on explicit token + matching Available-Dictionary
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: dcz
--- response_body_like eval
$::dcz_re
--- raw_response_headers_like eval
qr/Vary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site/
--- raw_response_headers_unlike eval
qr/Vary: Accept-Encoding\r/
--- no_error_log
[error]



=== TEST 2: dcb elects likewise, with its 36-byte raw prologue
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: br, dcb\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: dcb
--- response_body_like eval
$::dcb_re
--- no_error_log
[error]



=== TEST 3: no Available-Dictionary -> base coding, Vary still hoisted
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers
Accept-Encoding: zstd, dcz
--- response_headers
Content-Encoding: zstd
--- raw_response_headers_like eval
qr/Vary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site/
--- no_error_log
[error]



=== TEST 4: an unknown hash degrades to the base coding
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::bad_b64:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 5: a malformed byte sequence (no colons) degrades gracefully
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: $::b64}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 6: a wrong-length base64 value degrades gracefully
# WRINKLES 16 territory: the length rules are strict — encoded length
# must be exactly 44; anything else negotiates nothing
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :SGVsbG8=:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 6b: a trailing space after the byte sequence still negotiates
# nginx's header parser drops the SP on both sides of a value before the
# module sees it, so the decoder needs no trim of its own (and has none,
# like the parent's). The HTAB twin is deliberately not pinned: nginx
# keeps a tab inside the value today (the decoder then calls the field
# malformed) but nginx/nginx#1554 strips it like the SP, so the outcome
# flips with the nginx version.
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64: }
--- response_headers
Content-Encoding: dcz
--- no_error_log
[error]



=== TEST 7: "*" must never elect a dictionary coding
# only a client that actually holds the dictionary can decode dcz/dcb;
# a blanket wildcard is not that statement
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: *\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 8: dcz accepted WITHOUT zstd still gets dcz
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: dcz
--- response_body_like eval
$::dcz_re
--- no_error_log
[error]



=== TEST 9: identity clients still vary — ONE combined line
# a delegated AE line plus a literal AD line used to mean two
# Vary lines on the wire, and first-line-keyed caches would drop the
# dictionary axis. Dict locations now push the single combined line
# and skip delegation entirely (gzip_vary on here must NOT produce a
# second line).
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- raw_response_headers_like eval
qr/Vary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site/
--- raw_response_headers_unlike eval
qr/Vary: Accept-Encoding\r/
--- response_body
negotiation fixture body, long enough to compress meaningfully
--- no_error_log
[error]



=== TEST 10: a location with no dictionaries does not vary on it
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers
Accept-Encoding: zstd
--- response_headers
Content-Encoding: zstd
--- raw_response_headers_unlike: Available-Dictionary
--- no_error_log
[error]



=== TEST 11: a location's own dict list replaces the inherited one wholesale
# http declares A; the location declares only B. A client holding A
# gets the BASE coding in that location — A is not active there. The
# RFC's alias-merge rule, witnessed end to end.
--- user_files eval
[ [ "a.dict" => $::dict ], [ "b.dict" => ("other material entirely\n" x 40) ] ]
--- http_config
    compression_dict_file html/a.dict;
--- config
    location /t {
        compression_dict_file html/b.dict;
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 12: an inherited dict list negotiates in a child location
# the complement of TEST 11: the location declares nothing and inherits
# http's list — the same client now gets dcz
--- user_files eval
[ [ "a.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/a.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: dcz
--- response_body_like eval
$::dcz_re
--- no_error_log
[error]



=== TEST 13: a 43-character byte sequence degrades gracefully
# one under the only valid encoded length (WRINKLES 16's rule is
# `== 44`); charset-valid so only the length gate rejects it
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :} . ("A" x 43) . qq{:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 14: a 45-character byte sequence degrades gracefully
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :} . ("A" x 45) . qq{:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]


=== TEST 15: dict bypass — the real-browser case (sidecar present, dcz wins)
# the production soak's finding: a browser holding the dictionary
# sends browser-shaped AE + Available-Dictionary, but the static
# module serves the .br sidecar before the filter can negotiate.
# compression_static_dict_bypass stands the static handler aside for
# exactly those requests; the filter then elects dcz with the
# combined Vary line.
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_static on;
        compression_static_dict_bypass on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        gzip_vary on;
        root html;
    }
--- request
GET /f/app.js
--- more_headers eval
qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: dcz
--- response_body_like eval
$::dcz_re
--- raw_response_headers_like eval
qr/Vary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site/
--- raw_response_headers_unlike eval
qr/Vary:.*Vary:/s
--- no_error_log
[error]



=== TEST 15b: control — without the bypass, the sidecar wins
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_static on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        gzip_vary on;
        root html;
    }
--- request
GET /f/app.js
--- more_headers eval
qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: br
--- response_body eval
$::br_sidecar
--- no_error_log
[error]



=== TEST 15c: bypass + store MISS keeps the sidecar
# an Available-Dictionary the store doesn't hold (none registered yet, a
# locale or an old release left out): standing aside would only buy a
# per-request compression in the base coding, so the static handler
# asks $compression_dict_hit first and serves the sidecar. It used to
# stand aside here and forfeit the sidecar, which production deploys
# found to be the common case, not the rare one.
#
# The sidecar goes out under the same three-field Vary line the filter
# sent for this request before: with a dictionary the store holds, the
# same URI and Accept-Encoding get dcz, so a shared cache must not key
# this response on Accept-Encoding alone. One line: "gzip_vary on" is
# here to prove the core header filter adds no Accept-Encoding line of
# its own beside it.
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_static on;
        compression_static_dict_bypass on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        gzip_vary on;
        root html;
    }
--- request
GET /f/app.js
--- more_headers eval
qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::bad_b64:}
--- response_headers
Content-Encoding: br
--- response_body eval
$::br_sidecar
--- raw_response_headers_like eval
qr/Vary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site\r\n/
--- raw_response_headers_unlike eval
qr/Vary:.*Vary:/s
--- no_error_log
[error]



=== TEST 15d: bypass + a held dictionary the gates refuse keeps the sidecar
# the store holds it, but Sec-Fetch-Site says cross-site: the filter
# would refuse the dictionary coding (TEST 16), so $compression_dict_hit,
# which applies match_dict()'s gates, says no and the sidecar is served
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_static on;
        compression_static_dict_bypass on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        gzip_vary on;
        root html;
    }
--- request
GET /f/app.js
--- more_headers eval
qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::b64:\nSec-Fetch-Site: cross-site}
--- response_headers
Content-Encoding: br
--- response_body eval
$::br_sidecar
--- raw_response_headers_like eval
qr/Vary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site\r\n/
--- no_error_log
[error]



=== TEST 15e: bypass + a held dictionary, filter off here, keeps the sidecar
# the dictionary is in the inherited store, but "compression off" in
# this location: nothing would negotiate, so standing aside would serve
# identity
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression off;
        compression_static on;
        compression_static_dict_bypass on;
        default_type text/javascript;
        gzip_vary on;
        root html;
    }
--- request
GET /f/app.js
--- more_headers eval
qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: br
--- response_body eval
$::br_sidecar
--- no_error_log
[error]



=== TEST 15f: bypass overrides always mode for a held dictionary
# "always" ignores Accept-Encoding when it picks a sidecar, but standing
# aside for a dictionary the filter holds is the operator's explicit
# request, in every mode
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_static always;
        compression_static_dict_bypass on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        gzip_vary on;
        root html;
    }
--- request
GET /f/app.js
--- more_headers eval
qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: dcz
--- response_body_like eval
$::dcz_re
--- no_error_log
[error]



=== TEST 15g: $compression_dict_hit is "1" for a held dictionary
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        add_header X-Dict-Hit "<$compression_dict_hit>";
        root html;
    }
--- request
GET /f/app.js
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: dcz
X-Dict-Hit: <1>
--- no_error_log
[error]



=== TEST 15h: $compression_dict_hit is empty for a miss, and without a dictionary coding
# a dictionary the store doesn't hold, then a held one the client
# doesn't ask to be sent in a dictionary coding (no dcz/dcb in
# Accept-Encoding): neither gets one
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        add_header X-Dict-Hit "<$compression_dict_hit>";
        root html;
    }
--- request eval
["GET /f/app.js", "GET /f/app.js"]
--- more_headers eval
[qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::bad_b64:},
 qq{Accept-Encoding: zstd\nAvailable-Dictionary: :$::b64:}]
--- response_headers eval
["Content-Encoding: zstd\nX-Dict-Hit: <>", "Content-Encoding: zstd\nX-Dict-Hit: <>"]
--- no_error_log
[error]



=== TEST 15i: asking for the hit leaves compression_bypass to the header filter
# compression_bypass predicates are read by the header filter, when the
# response headers exist. $sent_http_* variables and a map over one are
# cached for the request on their first read, so the same predicate
# read from the content phase, where the static handler asks
# $compression_dict_hit, would be cached empty and never fire. The
# second request holds the dictionary and still gets the bypass.
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
    map $sent_http_content_type $skip_js {
        default      0;
        ~javascript  1;
    }
--- config
    location /f/ {
        compression on;
        compression_bypass $skip_js;
        compression_static on;
        compression_static_dict_bypass on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        root html;
    }
--- request eval
["GET /f/app.js", "GET /f/app.js"]
--- more_headers eval
[qq{Accept-Encoding: zstd, dcz},
 qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}]
--- raw_response_headers_unlike eval
[qr/Content-Encoding/, qr/Content-Encoding/]
--- response_body eval
[$::src_js, $::src_js]
--- no_error_log
[error]



=== TEST 15j: the hit is asked again in the location an internal redirect lands in
# /a/ holds the client's dictionary and has no such file; its 404 is
# redirected to /b/, which has the file and its sidecar but a store of
# its own without that dictionary. The answer read in /a/ must not be
# reused there: /b/ keeps the sidecar.
--- user_files eval
[ [ "b/app.js" => $::src_js ], [ "b/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ], [ "other.dict" => $::many[0] ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /a/ {
        compression on;
        compression_static on;
        compression_static_dict_bypass on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        root html;
        error_page 404 = /b/app.js;
    }
    location /b/ {
        compression_dict_file html/other.dict;
        compression on;
        compression_static on;
        compression_static_dict_bypass on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        root html;
    }
--- request
GET /a/app.js
--- more_headers eval
qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: br
--- response_body eval
$::br_sidecar
--- error_log
a/app.js" failed (2: No such file or directory)



=== TEST 15k: the kept sidecar's Vary is one line even after an earlier sidecar varied
# Two sidecars, and a client that takes zstd but not br: the probe loop
# finds the usable .br first and emits "Vary: Accept-Encoding" for it,
# as for any usable sidecar, then serves the .zst. Kept on a dictionary
# miss, that response needs the three-field line, and gets it by widening
# the line already there, not as a second one. No gzip_vary here, so the
# first line is the module's own; TEST 15c is the gzip_vary side.
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "f/app.js.zst" => $::zst_sidecar ], [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_static on;
        compression_static_order br zstd;
        compression_static_dict_bypass on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        root html;
    }
--- request
GET /f/app.js
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::bad_b64:}
--- response_headers
Content-Encoding: zstd
--- response_body eval
$::zst_sidecar
--- raw_response_headers_like eval
qr/Vary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site\r\n/
--- raw_response_headers_unlike eval
qr/Vary:.*Vary:/s
--- no_error_log
[error]



=== TEST 15l: always mode varies too for a sidecar kept on a dictionary miss
# "always" ignores Accept-Encoding to pick a sidecar and so never varies
# (03-static.t). With the bypass on, a request carrying a dictionary and
# a dictionary coding is the exception: Accept-Encoding and
# Available-Dictionary were both read to get here.
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_static always;
        compression_static_dict_bypass on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        root html;
    }
--- request eval
["GET /f/app.js", "GET /f/app.js"]
--- more_headers eval
[qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::bad_b64:},
 qq{Accept-Encoding: gzip, deflate, br, zstd}]
--- response_headers eval
["Content-Encoding: br\nVary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site",
 "Content-Encoding: br\n! Vary"]
--- response_body eval
[$::br_sidecar, $::br_sidecar]
--- no_error_log
[error]



=== TEST 15m: standing aside leaves the three-field Vary on whatever the filter then sends
# The static handler stands aside for a held dictionary, and the filter
# then declines the response anyway: under compression_min_length in
# /f/, a type it does not compress in /g/. The identity body that goes
# out was still chosen on Available-Dictionary (a client without the
# dictionary gets the sidecar), so it must carry the three-field line.
# It used to carry no Vary at all: the handler pushed nothing before it
# declined, and the filter never reached its own push. The parent's
# static module has pushed its key before declining since #222.
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "g/app.js" => $::src_js ], [ "g/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_static on;
        compression_static_dict_bypass on;
        compression_min_length 1m;
        compression_types text/javascript;
        default_type text/javascript;
        root html;
    }
    location /g/ {
        compression on;
        compression_static on;
        compression_static_dict_bypass on;
        compression_min_length 1;
        compression_types text/css;
        default_type text/javascript;
        gzip_vary on;
        root html;
    }
--- request eval
["GET /f/app.js", "GET /g/app.js"]
--- more_headers eval
[qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::b64:},
 qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::b64:}]
--- response_headers eval
["! Content-Encoding\nVary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site",
 "! Content-Encoding\nVary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site"]
--- response_body eval
[$::src_js, $::src_js]
--- raw_response_headers_unlike eval
[qr/Vary:.*Vary:/s, qr/Vary:.*Vary:/s]
--- no_error_log
[error]



=== TEST 15n: a sidecar the client does not take leaves one Vary line, not two
# No dictionary in the request. The static handler finds a usable .br,
# emits "Vary: Accept-Encoding" for it as for any usable sidecar, and
# declines because this client takes zstd only; the filter then
# compresses in a location with dictionaries, where its Vary is the
# three-field line. That used to be a second line beside the first. The
# filter now widens the one already there (/f/, the module's own line)
# or withdraws the gzip_vary delegation (/g/), so one line goes out.
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "g/app.js" => $::src_js ], [ "g/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /f/ {
        compression on;
        compression_static on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        root html;
    }
    location /g/ {
        compression on;
        compression_static on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        gzip_vary on;
        root html;
    }
--- request eval
["GET /f/app.js", "GET /g/app.js"]
--- more_headers eval
["Accept-Encoding: zstd", "Accept-Encoding: zstd"]
--- response_headers eval
["Content-Encoding: zstd\nVary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site",
 "Content-Encoding: zstd\nVary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site"]
--- raw_response_headers_unlike eval
[qr/Vary:.*Vary:/s, qr/Vary:.*Vary:/s]
--- no_error_log
[error]



=== TEST 15o: a bypass turned on above the location still asks the filter
# compression_static_dict_bypass at server level, inherited. The static
# module takes the variable's index only when the directive is "on"
# somewhere, noted as it is parsed at any level; if that missed this
# spelling, the handler would have nothing to ask and stand aside for
# the unknown dictionary too, and the second response would be zstd
# compressed per request instead of the sidecar.
--- user_files eval
[ [ "f/app.js" => $::src_js ], [ "f/app.js.br" => $::br_sidecar ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    compression_static_dict_bypass on;

    location /f/ {
        compression on;
        compression_static on;
        compression_min_length 1;
        compression_types text/javascript;
        default_type text/javascript;
        root html;
    }
--- request eval
["GET /f/app.js", "GET /f/app.js"]
--- more_headers eval
[qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::b64:},
 qq{Accept-Encoding: gzip, deflate, br, zstd, dcb, dcz\nAvailable-Dictionary: :$::bad_b64:}]
--- response_headers eval
["Content-Encoding: dcz", "Content-Encoding: br"]
--- no_error_log
[error]


=== TEST 16: Sec-Fetch-Site cross-site refuses the dictionary coding
# parent parity (RFC 9842 security considerations): dictionaries are
# same-origin-partitioned secrets — a cross-site response compressed
# against one leaks it. Refusal degrades to the base coding.
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "sec-fetch fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nSec-Fetch-Site: cross-site}
--- response_headers
Content-Encoding: zstd
--- raw_response_headers_like eval
qr/Vary: Accept-Encoding, Available-Dictionary, Sec-Fetch-Site/
--- no_error_log
[error]



=== TEST 16b: Sec-Fetch-Site same-origin is allowed
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "sec-fetch fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nSec-Fetch-Site: same-origin}
--- response_headers
Content-Encoding: dcz
--- no_error_log
[error]



=== TEST 16c: Sec-Fetch-Site none (address-bar navigation) is allowed
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "sec-fetch fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nSec-Fetch-Site: none}
--- response_headers
Content-Encoding: dcz
--- no_error_log
[error]



=== TEST 16d: same-site (subdomain) is refused — same-ORIGIN partitioning
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "sec-fetch fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nSec-Fetch-Site: same-site}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 17: dcz;q=0 is an explicit refusal despite a matching dictionary
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "refusal fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz;q=0\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 18: optional truth-wins — a stale supplied hash re-keys the entry
# the deploy-race shape: the generated line's hash predates the file's
# current bytes. With optional, the computed truth replaces it and a
# client holding the REAL file still negotiates dcz; strict mode would
# have refused to start.
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config eval
qq{compression_dict_file html/app.dict 0000000000000000000000000000000000000000000000000000000000000000 optional;\ncompression_dict_file html/app.dict;}
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "truth-wins fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: dcz
--- error_log
the file's computed hash wins


=== TEST 19: duplicate Sec-Fetch-Site fails closed (agreeable value LAST)
# Parent's #140, ported — with the hazard order inverted for this walk.
# Neither header is in nginx's headers_in table, so duplicates chain
# through to the module instead of being rejected. This walk keeps the
# LAST occurrence, so the dangerous shape here is a smuggled/merged
# duplicate APPENDING same-origin after a truthful cross-site: pre-fix
# the appended value won and the §8.3 gate switched off (this test
# answered dcz). More than one occurrence now refuses the dictionary
# coding outright; a browser never sends two, so nothing real degrades.
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "dup sec-fetch fixture body, long enough to compress\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nSec-Fetch-Site: cross-site\nSec-Fetch-Site: same-origin}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 19b: duplicate Sec-Fetch-Site fails closed regardless of order
# The agreeable value first: last-match already refused this shape (the
# cross-site line won), so this passes pre-fix too — kept because it
# pins the refusal as order-independent rather than an accident of
# which duplicate the walk happens to keep.
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "dup sec-fetch fixture body, long enough to compress\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nSec-Fetch-Site: same-origin\nSec-Fetch-Site: cross-site}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 19c: duplicate Available-Dictionary fails closed
# Same rule for the other un-tabled header: two AD lines — even
# identical, valid ones — refuse the dictionary coding. Pre-fix the
# last line silently decided the negotiation.
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "dup available-dictionary fixture body to compress\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 20: secure-context default fail-closed — dcz declines over cleartext
# No acknowledgement (this block opts out of the injected one via its
# secure_context section), and Test::Nginx speaks cleartext, so RFC 9842 §8 refuses the
# dictionary coding. The base coding still wins the election.
--- secure_context: real cleartext, no injected acknowledgement
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "secure-context fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 21: secure-context explicit off is identical to the default
--- secure_context: real cleartext, no injected acknowledgement
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_assume_secure_transport off;
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "secure-context fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 22: secure-context X-Forwarded-Proto https does NOT re-enable dcz
# The gate is transport, never a client-settable header: a forwarded
# scheme claim on a directly reachable listener must not switch dcz back
# on over cleartext. Same for the other three common spellings below.
--- secure_context: real cleartext, no injected acknowledgement
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "secure-context fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nX-Forwarded-Proto: https}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 23: secure-context Forwarded proto=https does NOT re-enable dcz
--- secure_context: real cleartext, no injected acknowledgement
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "secure-context fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nForwarded: proto=https}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 24: secure-context X-Forwarded-Scheme https does NOT re-enable dcz
--- secure_context: real cleartext, no injected acknowledgement
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "secure-context fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nX-Forwarded-Scheme: https}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 25: secure-context X-Url-Scheme https does NOT re-enable dcz
--- secure_context: real cleartext, no injected acknowledgement
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "secure-context fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:\nX-Url-Scheme: https}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 26: secure-context acknowledgement at location level re-enables dcz
# Proves the opt-in path itself works (not just the injected http-level
# one): this block opts out of the injection, sets the directive in the
# location, and dcz elects — exactly the TLS-terminating-proxy case.
--- secure_context: real cleartext, no injected acknowledgement
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        compression_dict_assume_secure_transport on;
        default_type text/html;
        gzip_vary on;
        return 200 "secure-context fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: dcz
--- response_body_like eval
$::dcz_re
--- no_error_log
[error]



=== TEST 27: secure-context inheritance — http on, location off wins
# Merge semantics: the acknowledgement inherits like any flag, and a
# location-level off overrides an http-level on.
--- secure_context: real cleartext, no injected acknowledgement
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_assume_secure_transport on;
    compression_dict_file html/app.dict;
--- config
    location /t {
        compression on;
        compression_min_length 1;
        compression_dict_assume_secure_transport off;
        default_type text/html;
        gzip_vary on;
        return 200 "secure-context fixture body, long enough to compress well\n";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]



=== TEST 28: trust_hashes on — the DECLARED literal is the live negotiation key
# The trust-verbatim proof (parent #220), the only observable way: the
# literal is deliberately not the file's hash, and the client
# advertising the DECLARED value elects dcz — with the dcz skippable
# frame embedding the declared bytes, not the computed ones. The
# file's true hash correspondingly no longer matches (second request
# degrades to plain zstd). Under the default this config refuses to
# load (01-dict-store TEST 8).
--- user_files eval
[ [ "app.dict" => $::dict ] ]
--- http_config eval
qq{    compression_dict_trust_hashes on;
    compression_dict_file html/app.dict $::odd_hex;\n}
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        gzip_vary on;
        return 200 "negotiation fixture body, long enough to compress meaningfully\n";
    }
--- request eval
["GET /t", "GET /t"]
--- more_headers eval
[qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::odd_b64:},
 qq{Accept-Encoding: zstd, dcz\nAvailable-Dictionary: :$::b64:}]
--- response_headers eval
["Content-Encoding: dcz",
 "Content-Encoding: zstd"]
--- response_body_like eval
[qr/^\x5E\x2A\x4D\x18\x20\x00\x00\x00\Q$::odd_raw\E\x28\xB5\x2F\xFD/s,
 qr/^\x28\xB5\x2F\xFD/s]
--- no_error_log
[error]

=== TEST 29: dict bypass is main-request-only — a subrequest keeps its sidecar
# parent #222's gate, back-ported: a subrequest inherits the main
# request's Available-Dictionary + dcz headers, but the filter never
# negotiates dictionary codings for subrequests — standing aside would
# hand the include to a filter that cannot dcz it, losing the sidecar
# for nothing. The .gz sidecar carries marker bytes (unvalidated by
# design, WRINKLES 21), so the composed page proves which path served
# the include: sidecar bytes = the gate held, source bytes = the
# subrequest wrongly stood aside.
--- user_files eval
[ [ "page.shtml" => qq{top[<!--#include virtual="/f/inc.txt" -->]bottom\n} ],
  [ "f/inc.txt" => "PLAIN-SOURCE-BYTES\n" ],
  [ "f/inc.txt.gz" => "GZ-SIDECAR-MARKER\n" ],
  [ "app.dict" => $::dict ] ]
--- http_config
    compression_dict_file html/app.dict;
--- config
    location /page.shtml {
        ssi on;
        default_type text/html;
        root html;
    }
    location /f/ {
        compression_static on;
        compression_static_dict_bypass on;
        default_type text/plain;
        gzip_vary on;
        root html;
    }
--- request
GET /page.shtml
--- more_headers eval
qq{Accept-Encoding: gzip, zstd, dcz\nAvailable-Dictionary: :$::b64:}
--- response_body_like
GZ-SIDECAR-MARKER
--- no_error_log
[error]



=== TEST 30: twenty dictionaries: the mid-list one negotiates through the binary search
# parent #322: above sixteen entries the lookup is a binary search over
# the pointer array sorted by digest at config load (an http-level list,
# inherited by the location, sorted at inheritance). The thirteenth
# dictionary in declaration order is neither first nor last of anything
# once sorted, so a search over an unsorted array would miss it.
--- user_files eval
\@::many_files
--- http_config eval
$::many_cfg
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        return 200 "negotiation fixture body, long enough to compress meaningfully
";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz
Available-Dictionary: :$::mid_b64:}
--- response_headers
Content-Encoding: dcz
--- response_body_like eval
qr/^\x5E\x2A\x4D\x18\x20\x00\x00\x00\Q$::mid_raw\E\x28\xB5\x2F\xFD/s
--- no_error_log
[error]


=== TEST 31: twenty dictionaries: the first-declared one still negotiates
# The same list; declaration order is not lookup order any more, and the
# first-declared dictionary must be found wherever the sort put it.
--- user_files eval
\@::many_files
--- http_config eval
$::many_cfg
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        return 200 "negotiation fixture body, long enough to compress meaningfully
";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz
Available-Dictionary: :$::b64:}
--- response_headers
Content-Encoding: dcz
--- response_body_like eval
$::dcz_re
--- no_error_log
[error]


=== TEST 32: twenty dictionaries: an unknown digest falls through to plain zstd
# The search's miss path: no entry has this digest, so negotiation
# declines dcz and the base coding serves.
--- user_files eval
\@::many_files
--- http_config eval
$::many_cfg
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        return 200 "negotiation fixture body, long enough to compress meaningfully
";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz
Available-Dictionary: :$::odd_b64:}
--- response_headers
Content-Encoding: zstd
--- no_error_log
[error]


=== TEST 33: sixteen dictionaries: at the threshold the lookup is still the linear scan
# nelts == 16 is not above the threshold. The last-declared dictionary
# is the one a scan that stopped a step early would miss.
--- user_files eval
\@::many16_files
--- http_config eval
$::many16_cfg
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        return 200 "negotiation fixture body, long enough to compress meaningfully
";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz
Available-Dictionary: :$::last16_b64:}
--- response_headers
Content-Encoding: dcz
--- response_body_like eval
qr/^\x5E\x2A\x4D\x18\x20\x00\x00\x00\Q$::last16_raw\E\x28\xB5\x2F\xFD/s
--- no_error_log
[error]


=== TEST 34: seventeen dictionaries: one past the threshold, the search reaches its upper edge
# nelts == 17 is the first count that binary-searches. The highest
# digest sorts last, so it is the entry a search whose upper bound was
# off by one would never probe.
--- user_files eval
\@::many17_files
--- http_config eval
$::many17_cfg
--- config
    location /t {
        compression on;
        compression_min_length 1;
        default_type text/html;
        return 200 "negotiation fixture body, long enough to compress meaningfully
";
    }
--- request
GET /t
--- more_headers eval
qq{Accept-Encoding: zstd, dcz
Available-Dictionary: :$::hi17_b64:}
--- response_headers
Content-Encoding: dcz
--- response_body_like eval
qr/^\x5E\x2A\x4D\x18\x20\x00\x00\x00\Q$::hi17_raw\E\x28\xB5\x2F\xFD/s
--- no_error_log
[error]
